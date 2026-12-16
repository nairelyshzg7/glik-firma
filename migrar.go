package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// migrar sube al backend lo que quedó en los archivos de la versión anterior.
// No borra nada: los archivos se eliminan a mano después de comprobar la base.
// Repetirlo no duplica certificados, pero sí el historial de validaciones.
func (s *server) migrar() error {
	certificados, fallos, err := recorrer(filepath.Join(s.dataDir, "certificados.jsonl"), s.avisarVentas)
	if err != nil {
		return err
	}
	validaciones, fallosValidacion, err := recorrer(filepath.Join(s.dataDir, "validaciones.jsonl"), func(v validation) error {
		if v.Validado == nil {
			return errors.New("validación sin resultado")
		}
		return s.avisarValidacion(v, true)
	})
	if err != nil {
		return err
	}
	log.Printf("Migrados: %d certificados (%d con error), %d validaciones (%d con error)", certificados, fallos, validaciones, fallosValidacion)
	if fallos+fallosValidacion > 0 {
		return errors.New("la migración quedó incompleta")
	}
	return nil
}

func recorrer[T any](path string, enviar func(T) error) (ok, fallos int, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for linea := 1; sc.Scan(); linea++ {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var item T
		e := json.Unmarshal(sc.Bytes(), &item)
		if e == nil {
			e = enviar(item)
		}
		if e != nil {
			fallos++
			log.Print(fmt.Sprintf("%s línea %d: %v", filepath.Base(path), linea, e))
			continue
		}
		ok++
	}
	return ok, fallos, sc.Err()
}
