package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// La cola guarda lo que PROCERT entregó hasta que el backend confirma que quedó
// en la base. Un archivo cifrado por entrega; se borra al confirmarse.

const (
	tipoCertificado = "certificado"
	tipoValidacion  = "validacion"
)

// errRechazo marca lo que el backend no va a aceptar por más que se reintente.
var errRechazo = errors.New("el backend rechazó los datos")

func (s *server) colaDir() string { return filepath.Join(s.dataDir, "pendientes") }

// La llave sale de FIRMA_JWT_SECRET: si se cambia, lo pendiente no se puede leer.
func (s *server) cifrador() (cipher.AEAD, error) {
	llave := sha256.Sum256(append([]byte("firma-qa/cola:"), s.secret...))
	bloque, err := aes.NewCipher(llave[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(bloque)
}

// encolar escribe la entrega en disco antes de intentar enviarla.
func (s *server) encolar(tipo string, v any) (string, error) {
	datos, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	aead, err := s.cifrador()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.colaDir(), 0700); err != nil {
		return "", err
	}
	azar := make([]byte, 4)
	if _, err := rand.Read(azar); err != nil {
		return "", err
	}
	// El nombre empieza por la hora para enviar en el orden de llegada.
	nombre := fmt.Sprintf("%s-%020d-%s", tipo, time.Now().UnixNano(), hex.EncodeToString(azar))
	tmp, err := os.CreateTemp(s.colaDir(), ".tmp-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(aead.Seal(nonce, nonce, datos, []byte(tipo)))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	return nombre, os.Rename(tmp.Name(), filepath.Join(s.colaDir(), nombre))
}

// enCola devuelve los pendientes de un tipo, del más viejo al más nuevo.
func (s *server) enCola(tipo string) []string {
	entradas, err := os.ReadDir(s.colaDir())
	if err != nil {
		return nil
	}
	var nombres []string
	for _, e := range entradas {
		if n := e.Name(); strings.HasPrefix(n, tipo+"-") && !strings.HasSuffix(n, ".rechazado") {
			nombres = append(nombres, n)
		}
	}
	sort.Strings(nombres)
	return nombres
}

func (s *server) leerPendiente(tipo, nombre string, v any) error {
	cifrado, err := os.ReadFile(filepath.Join(s.colaDir(), nombre))
	if err != nil {
		return err
	}
	aead, err := s.cifrador()
	if err != nil {
		return err
	}
	if len(cifrado) < aead.NonceSize() {
		return errors.New("archivo incompleto")
	}
	datos, err := aead.Open(nil, cifrado[:aead.NonceSize()], cifrado[aead.NonceSize():], []byte(tipo))
	if err != nil {
		return err
	}
	return json.Unmarshal(datos, v)
}

// enviarPendientes entrega la cola al backend. Solo lo llama el proceso de envío,
// así que no hay dos envíos a la vez.
func (s *server) enviarPendientes() {
	drenar(s, tipoCertificado, s.avisarVentas)
	drenar(s, tipoValidacion, func(v validation) error { return s.avisarValidacion(v, false) })
}

// avisarCola despierta al proceso de envío sin esperar por él.
func (s *server) avisarCola() {
	select {
	case s.hayPendientes <- struct{}{}:
	default:
	}
}

// drenar envía en orden y se detiene en el primer fallo pasajero, para que una
// validación vieja no llegue después de una nueva y la pise.
func drenar[T any](s *server, tipo string, enviar func(T) error) {
	for _, nombre := range s.enCola(tipo) {
		ruta := filepath.Join(s.colaDir(), nombre)
		var item T
		if err := s.leerPendiente(tipo, nombre, &item); err != nil {
			log.Printf("No se puede leer el pendiente %s: %v", nombre, err)
			continue
		}
		err := enviar(item)
		switch {
		case err == nil:
			if err := os.Remove(ruta); err != nil {
				log.Printf("No se pudo borrar el pendiente %s: %v", nombre, err)
			}
		case errors.Is(err, errRechazo):
			// Se aparta (sigue cifrado) para revisarlo sin frenar a los demás.
			log.Printf("El backend rechazó el pendiente %s: %v", nombre, err)
			_ = os.Rename(ruta, ruta+".rechazado")
		default:
			log.Printf("Envío al backend pendiente de reintento: %v", err)
			return
		}
	}
}

func (s *server) reintentarPendientes() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		s.enviarPendientes()
		select {
		case <-s.hayPendientes:
		case <-ticker.C:
		}
	}
}

// certificadoPendiente busca un certificado que aún no llegó a la base.
func (s *server) certificadoPendiente(cedula string) *certificate {
	nombres := s.enCola(tipoCertificado)
	for i := len(nombres) - 1; i >= 0; i-- {
		var c certificate
		if s.leerPendiente(tipoCertificado, nombres[i], &c) == nil && soloDigitos(string(c.CedulaUsuario)) == cedula {
			return &c
		}
	}
	return nil
}
