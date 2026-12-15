package main

import (
	"bufio"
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
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type server struct {
	user, password string
	secret         []byte
	dataDir        string
	ventasURL      string
	validacionURL  string
	// rifEmpresa es el RIF de Glik que se informa al entregar el certificado a PROCERT.
	rifEmpresa string
	ventasKey  string
	ventasHTTP *http.Client
	mu         sync.Mutex
}

func main() {
	s := &server{
		user: os.Getenv("FIRMA_USUARIO"), password: os.Getenv("FIRMA_CLAVE"), secret: []byte(os.Getenv("FIRMA_JWT_SECRET")), dataDir: os.Getenv("FIRMA_DATA_DIR"),
		ventasURL: strings.TrimSpace(os.Getenv("FIRMA_VENTAS_URL")), ventasKey: os.Getenv("FIRMA_VENTAS_API_KEY"), rifEmpresa: strings.TrimSpace(os.Getenv("FIRMA_RIF_EMPRESA")),
		ventasHTTP: &http.Client{Timeout: 5 * time.Second},
	}
	if s.user == "" || s.password == "" || len(s.secret) < 32 || s.dataDir == "" {
		log.Fatal("FIRMA_USUARIO, FIRMA_CLAVE, FIRMA_JWT_SECRET (mínimo 32 caracteres) y FIRMA_DATA_DIR son requeridos")
	}
	// Las validaciones van al mismo backend: .../certificados -> .../validaciones.
	s.validacionURL = strings.TrimSpace(os.Getenv("FIRMA_VENTAS_VALIDACIONES_URL"))
	if s.validacionURL == "" && strings.HasSuffix(s.ventasURL, "/certificados") {
		s.validacionURL = strings.TrimSuffix(s.ventasURL, "/certificados") + "/validaciones"
	}
	if s.ventasURL != "" && strings.TrimSpace(s.ventasKey) == "" {
		log.Fatal("FIRMA_VENTAS_API_KEY es requerido cuando FIRMA_VENTAS_URL está definido")
	}
	if err := os.MkdirAll(s.dataDir, 0700); err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("FIRMA_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8093"
	}
	srv := &http.Server{Addr: addr, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	go s.reintentarPendientes()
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
	if decode(w, r, &v, 1<<20) != nil || strings.TrimSpace(string(v.IDUsuario)) == "" || v.Validado == nil || !validDate(v.FechaValidacion) {
		respond(w, 400, false)
		return
	}
	if err := s.persist("validaciones.jsonl", v); err != nil {
		if errors.Is(err, errJSON) {
			respond(w, 400, false)
			return
		}
		log.Printf("No se pudo guardar callback validaciones.jsonl")
		respond(w, 500, false)
		return
	}
	// El backend de ventas necesita saber si hubo rechazo para pedir la corrección.
	if err := s.avisarValidacion(v); err != nil {
		s.encolar("pendientes-validaciones.jsonl", v)
		log.Printf("Aviso de validación al backend de ventas pendiente de reintento")
	}
	respond(w, 200, true)
}
func (s *server) certificate(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		respond(w, 401, false)
		return
	}
	var c certificate
	if decode(w, r, &c, 10<<20) != nil || strings.TrimSpace(string(c.CedulaUsuario)) == "" || c.CertificadoGenerado == "" || c.ClaveCertificado == "" || c.SerialCertificado == "" || !validDate(c.FechaEmitido) || !validDate(c.FechaVencimiento) {
		respond(w, 400, false)
		return
	}
	if err := s.persist("certificados.jsonl", c); err != nil {
		log.Printf("No se pudo guardar callback certificados.jsonl")
		respond(w, 500, false)
		return
	}
	if err := s.avisarVentas(c); err != nil {
		s.encolarHuella(c)
		log.Printf("Aviso al backend de ventas pendiente de reintento")
	}
	respond(w, 200, true)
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
	c, err := s.certificadoDe(cedula)
	if err != nil {
		log.Printf("No se pudo leer certificados.jsonl")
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

// certificadoDe devuelve el último certificado recibido para la cédula (solo dígitos).
func (s *server) certificadoDe(cedula string) (*certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(filepath.Join(s.dataDir, "certificados.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ultimo *certificate
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for sc.Scan() {
		var c certificate
		if json.Unmarshal(sc.Bytes(), &c) == nil && soloDigitos(string(c.CedulaUsuario)) == cedula {
			cc := c
			ultimo = &cc
		}
	}
	return ultimo, sc.Err()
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

var errJSON = errors.New("json")

func (s *server) persist(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errJSON
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(name, data)
}

func (s *server) appendLocked(name string, data []byte) error {
	file, err := os.OpenFile(filepath.Join(s.dataDir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	offset := info.Size()
	line := append(data, '\n')
	written, err := file.Write(line)
	if err == nil && written != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		_ = file.Truncate(offset)
		_ = file.Sync()
		return err
	}
	return nil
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

func (s *server) avisarVentas(c certificate) error {
	expira, ok := canonicalDate(c.FechaVencimiento)
	if !ok {
		return errors.New("fecha de vencimiento")
	}
	return s.postVentas(s.ventasURL, map[string]any{
		"cedula":           strings.TrimSpace(string(c.CedulaUsuario)),
		"fecha_expiracion": expira,
		"verified":         true,
	})
}

// avisarValidacion reenvía al backend de ventas la decisión de PROCERT.
func (s *server) avisarValidacion(v validation) error {
	fecha, _ := canonicalDate(v.FechaValidacion)
	return s.postVentas(s.validacionURL, map[string]any{
		"cedula":           strings.TrimSpace(string(v.IDUsuario)),
		"validado":         bool(*v.Validado),
		"observaciones":    string(v.Observaciones),
		"tipo_rechazo":     string(v.TipoRechazo),
		"id_operador":      string(v.IDOperador),
		"fecha_validacion": fecha,
	})
}

// postVentas hace POST al backend de ventas; sin URL configurada no hace nada.
func (s *server) postVentas(url string, payload any) error {
	if strings.TrimSpace(url) == "" {
		return nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.ventasKey)
	client := s.ventasHTTP
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("backend de ventas respondió %d", res.StatusCode)
	}
	return nil
}

func (s *server) encolarHuella(c certificate) { s.encolar("pendientes-ventas.jsonl", c) }

func (s *server) encolar(name string, v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = s.appendLocked(name, data)
}

func (s *server) reintentarPendientes() {
	if strings.TrimSpace(s.ventasURL) == "" {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		s.drenarPendientes()
		<-ticker.C
	}
}

func (s *server) drenarPendientes() {
	drenar(s, "pendientes-ventas.jsonl", s.avisarVentas)
	drenar(s, "pendientes-validaciones.jsonl", s.avisarValidacion)
}

// drenar reintenta los avisos pendientes de un archivo y deja solo los que siguen fallando.
func drenar[T any](s *server, name string, enviar func(T) error) {
	s.mu.Lock()
	path := filepath.Join(s.dataDir, name)
	raw, err := os.ReadFile(path)
	s.mu.Unlock()
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var failed []T
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var item T
		if json.Unmarshal(line, &item) == nil && enviar(item) != nil {
			failed = append(failed, item)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(failed) == 0 {
		_ = os.Remove(path)
		return
	}
	var buf bytes.Buffer
	for _, item := range failed {
		data, err := json.Marshal(item)
		if err != nil {
			continue
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	_ = os.WriteFile(path, buf.Bytes(), 0600)
}
