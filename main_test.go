package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type backendFalso struct {
	*httptest.Server
	caido        atomic.Bool
	rechaza      atomic.Bool
	mu           sync.Mutex
	certificados []map[string]any
	validaciones []map[string]any
	llave        string
}

func nuevoBackend(t *testing.T) *backendFalso {
	t.Helper()
	b := &backendFalso{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b.caido.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if b.rechaza.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		b.mu.Lock()
		defer b.mu.Unlock()
		b.llave = r.Header.Get("X-API-Key")
		switch r.URL.Path {
		case "/certificados":
			b.certificados = append(b.certificados, in)
			_, _ = w.Write([]byte(`{"data":{"certificado_guardado":true}}`))
		case "/validaciones":
			b.validaciones = append(b.validaciones, in)
		case "/certificados/consulta":
			for i := len(b.certificados) - 1; i >= 0; i-- {
				c := b.certificados[i]
				cedula, _ := c["cedula"].(string)
				if soloDigitos(cedula) == in["cedula"] {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": c})
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"ERR_CERTIFICADO_NO_ENCONTRADO"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *backendFalso) servidor(t *testing.T) *server {
	return &server{
		dataDir: t.TempDir(),
		user:    "procert", password: "pass", secret: []byte(strings.Repeat("x", 32)), rifEmpresa: "J123456789",
		ventasURL: b.URL + "/certificados", validacionURL: b.URL + "/validaciones", consultaURL: b.URL + "/certificados/consulta",
		ventasKey: "secreto-ventas", ventasHTTP: b.Client(),
	}
}

func clienteDe(s *server) func(path, token, body string) *httptest.ResponseRecorder {
	return func(path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, req)
		return w
	}
}

func tokenDe(t *testing.T, call func(path, token, body string) *httptest.ResponseRecorder) string {
	t.Helper()
	var auth struct {
		Token string `json:"token"`
	}
	r := call("/sign/login", "", `{"usuario":"procert","password":"pass"}`)
	if json.Unmarshal(r.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatal("login inválido")
	}
	return auth.Token
}

func TestCallbacks(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	call := clienteDe(s)
	if call("/sign/login", "", `{"usuario":"procert","clave":"mal"}`).Code != 401 {
		t.Fatal("login incorrecto aceptado")
	}
	// El manual de PROCERT envía "password".
	if r := call("/sign/login", "", `{"usuario":"procert","password":"pass"}`); r.Code != 200 || !strings.Contains(r.Body.String(), `"expiracion"`) {
		t.Fatalf("login con password: %d %s", r.Code, r.Body.String())
	}
	login := call("/sign/login", "", `{"usuario":"procert","clave":"pass"}`)
	var auth struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(login.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatal("login inválido")
	}
	body := `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T10:00:00","validado":false,"observaciones":"corregir"}`
	if call("/sign/validation", "", body).Code != 401 {
		t.Fatal("callback sin token aceptado")
	}
	if r := call("/sign/validation", auth.Token, body); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "true" {
		t.Fatalf("validación rechazada: %d %q", r.Code, r.Body.String())
	}
	if r := call("/sign/validation", "", body); strings.TrimSpace(r.Body.String()) != "false" {
		t.Fatalf("sin token debe responder false: %q", r.Body.String())
	}
	// Tipos flexibles: números y texto en idOperador/tiporechazo, "false" como texto.
	flex := `{"idUsuario":12345678,"fechavalidacion":"2026-12-02T10:00:00","validado":"false","idOperador":7,"tiporechazo":2}`
	if r := call("/sign/validation", auth.Token, flex); r.Code != 200 {
		t.Fatalf("validación con tipos flexibles: %d", r.Code)
	}
	if call("/sign/validation", auth.Token, `{"idUsuario":"1","fechavalidacion":"2026-12-02T10:00:00","validado":"quizás"}`).Code != 400 {
		t.Fatal("validado inválido aceptado")
	}
	s.enviarPendientes()
	if len(backend.validaciones) != 2 || backend.validaciones[0]["validado"] != false {
		t.Fatalf("validaciones no guardadas: %v", backend.validaciones)
	}
	cert := `{"certificadoGenerado":"Y2VydA==","claveCertificado":"clave","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	if call("/sign/certificate", auth.Token, cert).Code != 200 {
		t.Fatal("certificado rechazado")
	}
	// cedulaUsuario y serialCertificado pueden llegar como número.
	certNum := `{"certificadoGenerado":"Y2VydA==","claveCertificado":"clave","serialCertificado":1400,"cedulaUsuario":12345678,"fechaEmitido":"2024-11-12T15:21:24-04:00","fechaVencimiento":"2025-11-12T15:21:24-04:00"}`
	if r := call("/sign/certificate", auth.Token, certNum); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "true" {
		t.Fatalf("certificado con números: %d %q", r.Code, r.Body.String())
	}
	if call("/sign/certificate", auth.Token+"x", cert).Code != 401 {
		t.Fatal("token alterado aceptado")
	}
	if call("/sign/validation", auth.Token, `{"idUsuario":"12345678"}`).Code != 400 {
		t.Fatal("datos incompletos aceptados")
	}
}

func TestAvisoVentas(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	call := clienteDe(s)
	cert := `{"certificadoGenerado":"Y2VydA==","claveCertificado":"clave","publicKey":"pub","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	if w := call("/sign/certificate", tokenDe(t, call), cert); w.Code != 200 {
		t.Fatalf("certificado: %d", w.Code)
	}
	s.enviarPendientes()
	got := backend.certificados[0]
	for campo, want := range map[string]any{
		"cedula": "12345678", "verified": true, "certificado_generado": "Y2VydA==", "clave_certificado": "clave",
		"public_key": "pub", "serial_certificado": "serial", "fecha_emitido": "2026-12-02T10:00:00",
		"fecha_vencimiento": "2027-12-02T10:00:00", "fecha_expiracion": "2027-12-02T14:00:00Z",
	} {
		if got[campo] != want {
			t.Fatalf("%s: %v", campo, got[campo])
		}
	}
	if backend.llave != "secreto-ventas" {
		t.Fatal("sin llave")
	}
}

func TestSinBackendQuedaCifradoEnColaYSeBorraAlConfirmar(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	call := clienteDe(s)
	token := tokenDe(t, call)
	backend.caido.Store(true)
	cert := `{"certificadoGenerado":"Q0VSVC1TRUNSRVRP","claveCertificado":"CLAVE-SECRETA","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	rechazoAR := `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T10:00:00","validado":false}`
	aprobado := `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T11:00:00","validado":true}`
	for _, c := range [][2]string{{"/sign/certificate", cert}, {"/sign/validation", rechazoAR}, {"/sign/validation", aprobado}} {
		if r := call(c[0], token, c[1]); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "true" {
			t.Fatalf("%s: %d %q", c[0], r.Code, r.Body.String())
		}
	}
	archivos, _ := os.ReadDir(s.colaDir())
	if len(archivos) != 3 {
		t.Fatalf("pendientes: %d", len(archivos))
	}
	for _, a := range archivos {
		b, _ := os.ReadFile(filepath.Join(s.colaDir(), a.Name()))
		info, _ := a.Info()
		if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "Q0VSVC1TRUNSRVRP") || strings.Contains(string(b), "12345678") || info.Mode().Perm() != 0600 {
			t.Fatal("pendiente legible")
		}
	}
	// Mientras está pendiente, /sign/cert lo entrega desde la cola.
	if r := call("/sign/cert", token, `{"idUsuario":"12345678"}`); !strings.Contains(r.Body.String(), "Q0VSVC1TRUNSRVRP") {
		t.Fatalf("consulta pendiente: %d %s", r.Code, r.Body.String())
	}
	backend.caido.Store(false)
	s.enviarPendientes()
	if archivos, _ := os.ReadDir(s.colaDir()); len(archivos) != 0 {
		t.Fatalf("la cola no se limpió: %d", len(archivos))
	}
	if len(backend.certificados) != 1 || len(backend.validaciones) != 2 ||
		backend.validaciones[0]["validado"] != false || backend.validaciones[1]["validado"] != true {
		t.Fatalf("entregas fuera de orden: %v", backend.validaciones)
	}
}

func TestRespondeSinEsperarAlBackend(t *testing.T) {
	soltar := make(chan struct{})
	lento := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-soltar }))
	defer lento.Close()
	defer close(soltar)
	s := nuevoBackend(t).servidor(t)
	s.validacionURL, s.ventasHTTP = lento.URL, lento.Client()
	s.hayPendientes = make(chan struct{}, 1)
	call := clienteDe(s)
	token := tokenDe(t, call)
	inicio := time.Now()
	r := call("/sign/validation", token, `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T10:00:00","validado":true}`)
	if r.Code != 200 || time.Since(inicio) > time.Second {
		t.Fatalf("%d en %s", r.Code, time.Since(inicio))
	}
	if len(s.hayPendientes) != 1 || len(s.enCola(tipoValidacion)) != 1 {
		t.Fatal("no quedó pendiente de envío")
	}
}

func TestRechazoDelBackendSeApartaSinBloquear(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	call := clienteDe(s)
	token := tokenDe(t, call)
	validacion := `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T10:00:00","validado":true}`
	call("/sign/validation", token, validacion)
	backend.rechaza.Store(true)
	s.enviarPendientes()
	archivos, _ := os.ReadDir(s.colaDir())
	if len(s.enCola(tipoValidacion)) != 0 || len(archivos) != 1 || !strings.HasSuffix(archivos[0].Name(), ".rechazado") {
		t.Fatalf("no se apartó: %v", archivos)
	}
}

func TestCertificadoQueNoEsBase64RespondeFalse(t *testing.T) {
	s := nuevoBackend(t).servidor(t)
	call := clienteDe(s)
	cert := `{"certificadoGenerado":"no es base64 !","claveCertificado":"clave","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	if r := call("/sign/certificate", tokenDe(t, call), cert); r.Code != 400 || len(s.enCola(tipoCertificado)) != 0 {
		t.Fatalf("%d %q", r.Code, r.Body.String())
	}
}

func TestRutaDeConsultaInexistenteNoEsUsuarioNoEncontrado(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	s.consultaURL = backend.URL + "/no-existe"
	call := clienteDe(s)
	if r := call("/sign/cert", tokenDe(t, call), `{"idUsuario":"12345678"}`); r.Code != 500 {
		t.Fatalf("consulta: %d %s", r.Code, r.Body.String())
	}
}

func TestMigrarArchivosAnteriores(t *testing.T) {
	backend := nuevoBackend(t)
	s := backend.servidor(t)
	cert := `{"certificadoGenerado":"Y2VydA==","claveCertificado":"clave","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	validacion := `{"idUsuario":"12345678","fechavalidacion":"2026-12-02T10:00:00","validado":false}`
	for nombre, linea := range map[string]string{"certificados.jsonl": cert, "validaciones.jsonl": validacion} {
		if err := os.WriteFile(filepath.Join(s.dataDir, nombre), []byte(linea+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrar(); err != nil {
		t.Fatal(err)
	}
	if len(backend.certificados) != 1 || len(backend.validaciones) != 1 || backend.validaciones[0]["historico"] != true {
		t.Fatalf("migración: %v %v", backend.certificados, backend.validaciones)
	}
}

func TestConsultaDeCertificadoParaFirmar(t *testing.T) {
	call := clienteDe(nuevoBackend(t).servidor(t))
	do := func(token, body string) *httptest.ResponseRecorder { return call("/sign/cert", token, body) }
	token := tokenDe(t, call)
	if do("", `{"idUsuario":"21412510"}`).Code != 401 {
		t.Fatal("la consulta sin token debe rechazarse")
	}
	// Sin ningún certificado recibido: usuario no encontrado.
	if r := do(token, `{"idUsuario":"21412510"}`); r.Code != 200 || !strings.Contains(r.Body.String(), `"respuestaConsulta":"404"`) {
		t.Fatalf("sin certificado: %d %s", r.Code, r.Body.String())
	}
	// Se guarda por el callback de entrega de certificado y se consulta por cédula.
	cert := `{"certificadoGenerado":"Q0VSVDY0","claveCertificado":"CLAVE64","serialCertificado":"1400AB","cedulaUsuario":"V-21412510","fechaEmitido":"2026-12-15T14:42:38","fechaVencimiento":"2027-12-15T14:42:38"}`
	call("/sign/certificate", token, cert)
	for _, id := range []string{`"21412510"`, `21412510`, `"V21412510"`} {
		r := do(token, `{"idUsuario":`+id+`}`)
		var out certificadoConsulta
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &out) != nil || out.RespuestaConsulta != "200" ||
			out.CertificadoGenerado != "Q0VSVDY0" || out.ClaveCertificado != "CLAVE64" || out.SerialCertificado != "1400AB" ||
			out.CedulaUsuario != "21412510" || out.RifEmpresa != "J123456789" {
			t.Fatalf("consulta con %s: %d %s", id, r.Code, r.Body.String())
		}
	}
	if r := do(token, `{"idUsuario":"99999999"}`); !strings.Contains(r.Body.String(), `"respuestaConsulta":"404"`) {
		t.Fatal("otro usuario no debe encontrar el certificado")
	}
}
