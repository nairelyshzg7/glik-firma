package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	if call("/sign/validation", auth.Token, body).Code != 200 {
		t.Fatal("validación rechazada")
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
