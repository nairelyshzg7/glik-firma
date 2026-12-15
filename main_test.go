package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCallbacks(t *testing.T) {
	dir := t.TempDir()
	s := &server{user: "procert", password: "pass", secret: []byte(strings.Repeat("x", 32)), dataDir: dir}
	call := func(path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, req)
		return w
	}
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
	data, err := os.ReadFile(filepath.Join(dir, "validaciones.jsonl"))
	if err != nil || !bytes.Contains(data, []byte(`"validado":false`)) {
		t.Fatal("validación no guardada")
	}
	info, err := os.Stat(filepath.Join(dir, "validaciones.jsonl"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permisos incorrectos")
	}
	cert := `{"certificadoGenerado":"cert","claveCertificado":"clave","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	if call("/sign/certificate", auth.Token, cert).Code != 200 {
		t.Fatal("certificado rechazado")
	}
	// cedulaUsuario y serialCertificado pueden llegar como número.
	certNum := `{"certificadoGenerado":"cert","claveCertificado":"clave","serialCertificado":1400,"cedulaUsuario":12345678,"fechaEmitido":"2024-11-12T15:21:24-04:00","fechaVencimiento":"2025-11-12T15:21:24-04:00"}`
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
	dir := t.TempDir()
	var got struct {
		Cedula          string `json:"cedula"`
		FechaExpiracion string `json:"fecha_expiracion"`
		Verified        bool   `json:"verified"`
		Key             string
	}
	ventas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Key = r.Header.Get("X-API-Key")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer ventas.Close()
	s := &server{
		user: "procert", password: "pass", secret: []byte(strings.Repeat("x", 32)), dataDir: dir,
		ventasURL: ventas.URL, ventasKey: "secreto-ventas", ventasHTTP: ventas.Client(),
	}
	req := httptest.NewRequest(http.MethodPost, "/sign/login", strings.NewReader(`{"usuario":"procert","clave":"pass"}`))
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, req)
	var auth struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &auth)
	cert := `{"certificadoGenerado":"cert","claveCertificado":"clave","serialCertificado":"serial","cedulaUsuario":"12345678","fechaEmitido":"2026-12-02T10:00:00","fechaVencimiento":"2027-12-02T10:00:00"}`
	req = httptest.NewRequest(http.MethodPost, "/sign/certificate", strings.NewReader(cert))
	req.Header.Set("Authorization", "Bearer "+auth.Token)
	w = httptest.NewRecorder()
	s.routes().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("certificado: %d", w.Code)
	}
	if got.Cedula != "12345678" || !got.Verified || got.Key != "secreto-ventas" || got.FechaExpiracion == "" {
		t.Fatalf("aviso inesperado: %+v", got)
	}
}

func TestValidacionSeReenviaAlBackendYSeReintenta(t *testing.T) {
	dir := t.TempDir()
	var got struct {
		Cedula, Observaciones, TipoRechazo, FechaValidacion string
		Validado                                            bool
		Key                                                 string
	}
	var caido atomic.Bool
	caido.Store(true)
	ventas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if caido.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		got.Key = r.Header.Get("X-API-Key")
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		got.Cedula, _ = in["cedula"].(string)
		got.Observaciones, _ = in["observaciones"].(string)
		got.TipoRechazo, _ = in["tipo_rechazo"].(string)
		got.FechaValidacion, _ = in["fecha_validacion"].(string)
		got.Validado, _ = in["validado"].(bool)
		w.WriteHeader(http.StatusOK)
	}))
	defer ventas.Close()
	s := &server{
		user: "procert", password: "pass", secret: []byte(strings.Repeat("x", 32)), dataDir: dir,
		ventasURL: ventas.URL + "/certificados", validacionURL: ventas.URL + "/validaciones",
		ventasKey: "secreto-ventas", ventasHTTP: ventas.Client(),
	}
	call := func(path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, req)
		return w
	}
	var auth struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(call("/sign/login", "", `{"usuario":"procert","password":"pass"}`).Body.Bytes(), &auth)
	rechazo := `{"idUsuario":"21412510","fechavalidacion":"2026-12-15T11:13:17-04:00","idOperador":"OperadorAR","observaciones":"Faltan datos","tiporechazo":"0","validado":false}`

	// Con el backend caído: PROCERT recibe true igual y el aviso queda en cola.
	if r := call("/sign/validation", auth.Token, rechazo); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "true" {
		t.Fatalf("validación: %d %q", r.Code, r.Body.String())
	}
	if data, err := os.ReadFile(filepath.Join(dir, "pendientes-validaciones.jsonl")); err != nil || !bytes.Contains(data, []byte("21412510")) {
		t.Fatal("el aviso no quedó pendiente")
	}

	// Al volver el backend, el reintento lo entrega y vacía la cola.
	caido.Store(false)
	s.drenarPendientes()
	if got.Cedula != "21412510" || got.Validado || got.Observaciones != "Faltan datos" || got.TipoRechazo != "0" ||
		got.Key != "secreto-ventas" {
		t.Fatalf("aviso inesperado: %+v", got)
	}
	if got.FechaValidacion != "2026-12-15T15:13:17Z" {
		t.Fatalf("fecha en UTC esperada, obtuve %q", got.FechaValidacion)
	}
	if _, err := os.Stat(filepath.Join(dir, "pendientes-validaciones.jsonl")); err == nil {
		t.Fatal("la cola debía quedar vacía")
	}
}

func TestConsultaDeCertificadoParaFirmar(t *testing.T) {
	dir := t.TempDir()
	s := &server{user: "procert", password: "pass", secret: []byte(strings.Repeat("x", 32)), dataDir: dir, rifEmpresa: "J123456789"}
	call := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/sign/cert", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, req)
		return w
	}
	login := httptest.NewRecorder()
	s.routes().ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/sign/login", strings.NewReader(`{"usuario":"procert","password":"pass"}`)))
	var auth struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(login.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatal("login inválido")
	}
	if call("", `{"idUsuario":"21412510"}`).Code != 401 {
		t.Fatal("la consulta sin token debe rechazarse")
	}
	// Sin ningún certificado recibido: usuario no encontrado.
	if r := call(auth.Token, `{"idUsuario":"21412510"}`); r.Code != 200 || !strings.Contains(r.Body.String(), `"respuestaConsulta":"404"`) {
		t.Fatalf("sin certificado: %d %s", r.Code, r.Body.String())
	}
	// Se guarda por el callback de entrega de certificado y se consulta por cédula.
	cert := `{"certificadoGenerado":"CERT64","claveCertificado":"CLAVE64","serialCertificado":"1400AB","cedulaUsuario":"V-21412510","fechaEmitido":"2026-12-15T14:42:38","fechaVencimiento":"2027-12-15T14:42:38"}`
	req := httptest.NewRequest(http.MethodPost, "/sign/certificate", strings.NewReader(cert))
	req.Header.Set("Authorization", "Bearer "+auth.Token)
	s.routes().ServeHTTP(httptest.NewRecorder(), req)
	for _, id := range []string{`"21412510"`, `21412510`, `"V21412510"`} {
		r := call(auth.Token, `{"idUsuario":`+id+`}`)
		var out certificadoConsulta
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &out) != nil || out.RespuestaConsulta != "200" ||
			out.CertificadoGenerado != "CERT64" || out.ClaveCertificado != "CLAVE64" || out.SerialCertificado != "1400AB" ||
			out.CedulaUsuario != "21412510" || out.RifEmpresa != "J123456789" {
			t.Fatalf("consulta con %s: %d %s", id, r.Code, r.Body.String())
		}
	}
	if r := call(auth.Token, `{"idUsuario":"99999999"}`); !strings.Contains(r.Body.String(), `"respuestaConsulta":"404"`) {
		t.Fatal("otro usuario no debe encontrar el certificado")
	}
}
