package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type server struct {
	user, password string
	secret         []byte
	dataDir        string
	ventasURL      string
	validacionURL  string
	consultaURL    string
	// rifEmpresa es el RIF de Glik que se informa al entregar el certificado a PROCERT.
	rifEmpresa string
	ventasKey  string
	ventasHTTP *http.Client
	// hayPendientes despierta al envío cuando entra algo en la cola.
	hayPendientes chan struct{}
}

func main() {
	s := &server{
		user: os.Getenv("FIRMA_USUARIO"), password: os.Getenv("FIRMA_CLAVE"), secret: []byte(os.Getenv("FIRMA_JWT_SECRET")), dataDir: os.Getenv("FIRMA_DATA_DIR"),
		ventasURL: strings.TrimSpace(os.Getenv("FIRMA_VENTAS_URL")), ventasKey: os.Getenv("FIRMA_VENTAS_API_KEY"), rifEmpresa: strings.TrimSpace(os.Getenv("FIRMA_RIF_EMPRESA")),
		// Guardar el certificado incluye subirlo al bucket.
		ventasHTTP:    &http.Client{Timeout: 20 * time.Second},
		hayPendientes: make(chan struct{}, 1),
	}
	if s.user == "" || s.password == "" || len(s.secret) < 32 || s.dataDir == "" {
		log.Fatal("FIRMA_USUARIO, FIRMA_CLAVE, FIRMA_JWT_SECRET (mínimo 32 caracteres) y FIRMA_DATA_DIR son requeridos")
	}
	// Las validaciones van al mismo backend: .../certificados -> .../validaciones.
	s.validacionURL = strings.TrimSpace(os.Getenv("FIRMA_VENTAS_VALIDACIONES_URL"))
	if s.validacionURL == "" && strings.HasSuffix(s.ventasURL, "/certificados") {
		s.validacionURL = strings.TrimSuffix(s.ventasURL, "/certificados") + "/validaciones"
	}
	s.consultaURL = strings.TrimSpace(os.Getenv("FIRMA_VENTAS_CONSULTA_URL"))
	if s.consultaURL == "" && s.ventasURL != "" {
		s.consultaURL = strings.TrimSuffix(s.ventasURL, "/") + "/consulta"
	}
	// Los datos de PROCERT viven en la base del backend; en disco solo esperan lo pendiente.
	if s.ventasURL == "" || s.validacionURL == "" || strings.TrimSpace(s.ventasKey) == "" {
		log.Fatal("FIRMA_VENTAS_URL (terminada en /certificados) y FIRMA_VENTAS_API_KEY son requeridos")
	}
	if len(os.Args) > 1 && os.Args[1] == "migrar" {
		if err := s.migrar(); err != nil {
			log.Fatal(err)
		}
		return
	}
	go s.reintentarPendientes()
	addr := os.Getenv("FIRMA_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8093"
	}
	srv := &http.Server{Addr: addr, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	log.Printf("Servicio de firma escuchando en %s", addr)
	log.Fatal(srv.ListenAndServe())
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { respond(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /sign/login", s.login)
	mux.HandleFunc("POST /sign/validation", s.validation)
	mux.HandleFunc("POST /sign/certificate", s.certificate)
	mux.HandleFunc("POST /sign/cert", s.consultarCertificado)
	return mux
}
func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func decode(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("JSON inválido")
	}
	return nil
}
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	// El manual de PROCERT envía "password"; también se acepta "clave".
	var input struct {
		Usuario  string `json:"usuario"`
		Clave    string `json:"clave"`
		Password string `json:"password"`
	}
	if decode(w, r, &input, 4096) != nil {
		respond(w, 400, false)
		return
	}
	if input.Clave == "" {
		input.Clave = input.Password
	}
	u, eu := sha256.Sum256([]byte(input.Usuario)), sha256.Sum256([]byte(s.user))
	p, ep := sha256.Sum256([]byte(input.Clave)), sha256.Sum256([]byte(s.password))
	if subtle.ConstantTimeCompare(u[:], eu[:])&subtle.ConstantTimeCompare(p[:], ep[:]) != 1 {
		respond(w, 401, false)
		return
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	expira := time.Now().Add(time.Hour)
	payload, _ := json.Marshal(map[string]any{"sub": s.user, "exp": expira.Unix()})
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(unsigned))
	respond(w, 200, map[string]any{"token": unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), "tipo": "Bearer", "expiraEn": 3600,
		"expiracion": expira.UTC().Format(time.RFC3339Nano)})
}
func (s *server) authorized(r *http.Request) bool {
	auth := strings.Fields(r.Header.Get("Authorization"))
	if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
		return false
	}
	parts := strings.Split(auth[1], ".")
	if len(parts) != 3 {
		return false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"HS256","typ":"JWT"}` {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}
	return json.Unmarshal(payload, &claims) == nil && claims.Sub == s.user && claims.Exp > time.Now().Unix()
}

// texto acepta texto, número, booleano o null: PROCERT no fija el tipo de
// campos como idOperador o tiporechazo.
type texto string

func (t *texto) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case nil:
		*t = ""
	case string:
		*t = texto(x)
	case float64, bool:
		*t = texto(strings.TrimSpace(string(b)))
	default:
		return errors.New("tipo no admitido")
	}
	return nil
}

// booleano acepta true/false o "true"/"false".
type booleano bool

func (v *booleano) UnmarshalJSON(b []byte) error {
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	switch y := x.(type) {
	case bool:
		*v = booleano(y)
	case string:
		switch strings.ToLower(strings.TrimSpace(y)) {
		case "true":
			*v = true
		case "false":
			*v = false
		default:
			return errors.New("validado inválido")
		}
	default:
		return errors.New("validado inválido")
	}
	return nil
}

type validation struct {
	IDUsuario       texto     `json:"idUsuario"`
	FechaValidacion string    `json:"fechavalidacion"`
	IDOperador      texto     `json:"idOperador"`
	Observaciones   texto     `json:"observaciones"`
	TipoRechazo     texto     `json:"tiporechazo"`
	Validado        *booleano `json:"validado"`
}
type certificate struct {
	CertificadoGenerado string `json:"certificadoGenerado"`
	ClaveCertificado    string `json:"claveCertificado"`
	PublicKey           string `json:"publicKey"`
	SerialCertificado   texto  `json:"serialCertificado"`
	CedulaUsuario       texto  `json:"cedulaUsuario"`
	FechaEmitido        string `json:"fechaEmitido"`
	FechaVencimiento    string `json:"fechaVencimiento"`
}

func validDate(value string) bool {
	if _, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return true
	}
	loc, err := time.LoadLocation("America/Caracas")
	if err != nil {
		return false
	}
	_, err = time.ParseInLocation("2006-01-02T15:04:05", value, loc)
	return err == nil
}
func (s *server) validation(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		respond(w, 401, false)
		return
	}
	var v validation
	if decode(w, r, &v, 1<<20) != nil || strings.TrimSpace(string(v.IDUsuario)) == "" || v.Validado == nil || !validDate(v.FechaValidacion) || soloDigitos(string(v.IDUsuario)) == "" {
		respond(w, 400, false)
		return
	}
	s.recibir(w, tipoValidacion, v)
}
func (s *server) certificate(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		respond(w, 401, false)
		return
	}
	var c certificate
	if decode(w, r, &c, 10<<20) != nil || strings.TrimSpace(string(c.CedulaUsuario)) == "" || c.CertificadoGenerado == "" || c.ClaveCertificado == "" || c.SerialCertificado == "" || !validDate(c.FechaEmitido) || !validDate(c.FechaVencimiento) || soloDigitos(string(c.CedulaUsuario)) == "" || !esBase64(c.CertificadoGenerado) {
		respond(w, 400, false)
		return
	}
	s.recibir(w, tipoCertificado, c)
}

// recibir guarda la entrega en la cola y responde sin esperar al backend. PROCERT
// recibe true cuando ya está escrita en disco.
func (s *server) recibir(w http.ResponseWriter, tipo string, v any) {
	if _, err := s.encolar(tipo, v); err != nil {
		log.Printf("No se pudo guardar la entrega de PROCERT: %v", err)
		respond(w, 500, false)
		return
	}
	respond(w, 200, true)
	s.avisarCola()
}

// certificadoConsulta es la respuesta de /sign/cert (API de respuesta, ed. 3, sección 9).
type certificadoConsulta struct {
	RespuestaConsulta   string `json:"respuestaConsulta"`
	Message             string `json:"message"`
	RifEmpresa          string `json:"rifEmpresa"`
	CedulaUsuario       string `json:"cedulaUsuario"`
	CertificadoGenerado string `json:"certificadoGenerado"`
	ClaveCertificado    string `json:"claveCertificado"`
	SerialCertificado   string `json:"serialCertificado"`
}

// consultarCertificado entrega a PROCERT el certificado del usuario para firmar.
func (s *server) consultarCertificado(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		respond(w, 401, false)
		return
	}
	var in struct {
		IDUsuario texto `json:"idUsuario"`
	}
	if decode(w, r, &in, 1<<20) != nil || soloDigitos(string(in.IDUsuario)) == "" {
		respond(w, 400, certificadoConsulta{RespuestaConsulta: "500", Message: "idUsuario requerido"})
		return
	}
	cedula := soloDigitos(string(in.IDUsuario))
	// Lo pendiente de enviar es más nuevo que lo que tiene la base.
	c, err := s.certificadoPendiente(cedula), error(nil)
	if c == nil {
		c, err = s.certificadoDe(cedula)
	}
	if err != nil {
		log.Printf("No se pudo consultar el certificado en el backend: %v", err)
		respond(w, 500, certificadoConsulta{RespuestaConsulta: "500", Message: "Error interno"})
		return
	}
	if c == nil {
		// El manual define el resultado en respuestaConsulta; el 404 HTTP queda para rutas inexistentes.
		respond(w, 200, certificadoConsulta{RespuestaConsulta: "404", Message: "Usuario no encontrado", CedulaUsuario: cedula})
		return
	}
	respond(w, 200, certificadoConsulta{
		RespuestaConsulta: "200", RifEmpresa: s.rifEmpresa, CedulaUsuario: cedula,
		CertificadoGenerado: c.CertificadoGenerado, ClaveCertificado: c.ClaveCertificado,
		SerialCertificado: string(c.SerialCertificado),
	})
}

// certificadoDe pide al backend el último certificado de la cédula (solo
// dígitos). Devuelve (nil, nil) si no hay ninguno.
func (s *server) certificadoDe(cedula string) (*certificate, error) {
	var out struct {
		Error string `json:"error"`
		Data  struct {
			CertificadoGenerado string `json:"certificado_generado"`
			ClaveCertificado    string `json:"clave_certificado"`
			SerialCertificado   string `json:"serial_certificado"`
		} `json:"data"`
	}
	status, err := s.llamarVentas(s.consultaURL, map[string]any{"cedula": cedula}, &out)
	if err != nil {
		return nil, err
	}
	// Un 404 de ruta inexistente no significa que el usuario no tenga certificado.
	if status == http.StatusNotFound && out.Error == "ERR_CERTIFICADO_NO_ENCONTRADO" {
		return nil, nil
	}
	if status != http.StatusOK || out.Data.CertificadoGenerado == "" {
		return nil, fmt.Errorf("backend de ventas respondió %d", status)
	}
	return &certificate{
		CertificadoGenerado: out.Data.CertificadoGenerado, ClaveCertificado: out.Data.ClaveCertificado,
		SerialCertificado: texto(out.Data.SerialCertificado),
	}, nil
}

// esBase64 admite saltos de línea y espacios, igual que el backend.
func esBase64(v string) bool {
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
	return err == nil && len(b) > 0
}

func soloDigitos(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func canonicalDate(value string) (string, bool) {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t.UTC().Format(time.RFC3339), true
	}
	loc, err := time.LoadLocation("America/Caracas")
	if err != nil {
		return "", false
	}
	t, err := time.ParseInLocation("2006-01-02T15:04:05", value, loc)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(time.RFC3339), true
}

// avisarVentas entrega al backend el certificado completo para que lo guarde.
func (s *server) avisarVentas(c certificate) error {
	expira, ok := canonicalDate(c.FechaVencimiento)
	if !ok {
		return errors.New("fecha de vencimiento")
	}
	var out struct {
		Data struct {
			CertificadoGuardado bool `json:"certificado_guardado"`
		} `json:"data"`
	}
	status, err := s.llamarVentas(s.ventasURL, map[string]any{
		"cedula":               strings.TrimSpace(string(c.CedulaUsuario)),
		"fecha_expiracion":     expira,
		"verified":             true,
		"certificado_generado": c.CertificadoGenerado,
		"clave_certificado":    c.ClaveCertificado,
		"public_key":           c.PublicKey,
		"serial_certificado":   string(c.SerialCertificado),
		"fecha_emitido":        c.FechaEmitido,
		"fecha_vencimiento":    c.FechaVencimiento,
	}, &out)
	if err != nil {
		return err
	}
	if err := rechazo(status); err != nil {
		return err
	}
	// Un backend anterior respondería 200 sin guardar el certificado.
	if status != http.StatusOK || !out.Data.CertificadoGuardado {
		return fmt.Errorf("backend de ventas respondió %d sin confirmar el guardado", status)
	}
	return nil
}

// avisarValidacion entrega al backend la decisión de PROCERT. historico marca
// una carga de datos viejos.
func (s *server) avisarValidacion(v validation, historico bool) error {
	fecha, _ := canonicalDate(v.FechaValidacion)
	status, err := s.llamarVentas(s.validacionURL, map[string]any{
		"cedula":           strings.TrimSpace(string(v.IDUsuario)),
		"validado":         bool(*v.Validado),
		"observaciones":    string(v.Observaciones),
		"tipo_rechazo":     string(v.TipoRechazo),
		"id_operador":      string(v.IDOperador),
		"fecha_validacion": fecha,
		"historico":        historico,
	}, nil)
	if err != nil {
		return err
	}
	if err := rechazo(status); err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("backend de ventas respondió %d", status)
	}
	return nil
}

func rechazo(status int) error {
	if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
		return fmt.Errorf("%w (%d)", errRechazo, status)
	}
	return nil
}

// llamarVentas hace POST al backend de ventas y, si out no es nil, decodifica
// la respuesta.
func (s *server) llamarVentas(url string, payload, out any) (int, error) {
	if strings.TrimSpace(url) == "" {
		return 0, errors.New("backend de ventas no configurado")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.ventasKey)
	client := s.ventasHTTP
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(res.Body, 20<<20)).Decode(out); err != nil {
			return res.StatusCode, fmt.Errorf("respuesta ilegible del backend (%d)", res.StatusCode)
		}
	}
	return res.StatusCode, nil
}
