package recovery

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func validReq() PutRequest {
	return PutRequest{
		Blob:             bytes.Repeat([]byte{1}, 64),
		KDFParams:        []byte(`{"kdf":"argon2id","salt":"c2FsdA=="}`),
		Version:          1,
		ExpectedRevision: 0,
	}
}

func TestValidateAcceptsValid(t *testing.T) {
	if err := validate(validReq()); err != nil {
		t.Fatalf("peticion valida rechazada: %v", err)
	}
	r := validReq()
	r.ExpectedRevision = 7
	if err := validate(r); err != nil {
		t.Fatalf("expected_revision > 0 rechazado: %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*PutRequest){
		"blob vacio":           func(r *PutRequest) { r.Blob = nil },
		"blob demasiado corto": func(r *PutRequest) { r.Blob = make([]byte, MinBlobSize-1) },
		"blob demasiado largo": func(r *PutRequest) { r.Blob = make([]byte, MaxBlobSize+1) },
		"version 0":            func(r *PutRequest) { r.Version = 0 },
		"version enorme":       func(r *PutRequest) { r.Version = MaxFormatVersion + 1 },
		"revision negativa":    func(r *PutRequest) { r.ExpectedRevision = -1 },
		"kdf ausente":          func(r *PutRequest) { r.KDFParams = nil },
		"kdf null":             func(r *PutRequest) { r.KDFParams = []byte(`null`) },
		"kdf vacio {}":         func(r *PutRequest) { r.KDFParams = []byte(`{}`) },
		"kdf array":            func(r *PutRequest) { r.KDFParams = []byte(`["a"]`) },
		"kdf string":           func(r *PutRequest) { r.KDFParams = []byte(`"x"`) },
		"kdf numero":           func(r *PutRequest) { r.KDFParams = []byte(`123`) },
		"kdf json roto":        func(r *PutRequest) { r.KDFParams = []byte(`{"a":`) },
		"kdf demasiado grande": func(r *PutRequest) {
			r.KDFParams = []byte(`{"a":"` + strings.Repeat("x", MaxKDFParamsSize) + `"}`)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := validReq()
			mutate(&r)
			err := validate(r)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("esperaba ErrInvalidInput, obtuve %v", err)
			}
		})
	}
}
