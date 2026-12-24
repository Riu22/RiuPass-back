package pairing

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRandomTokensHaveValidShape(t *testing.T) {
	for i := 0; i < 200; i++ {
		id, err := randomToken(idBytes)
		if err != nil {
			t.Fatal(err)
		}
		if !validID(id) {
			t.Fatalf("id generado no valido: %q", id)
		}
		tok, err := randomToken(pollTokenBytes)
		if err != nil {
			t.Fatal(err)
		}
		if !validPollToken(tok) {
			t.Fatalf("poll_token generado no valido: %q", tok)
		}
	}
}

func TestValidIDRejectsBadInput(t *testing.T) {
	good, _ := randomToken(idBytes)
	cases := map[string]string{
		"vacio":              "",
		"corto":              good[:len(good)-1],
		"largo":              good + "A",
		"caracter ilegal":    good[:5] + "*" + good[6:],
		"inyeccion de clave": good[:10] + ":x" + good[12:],
		"con relleno":        good + "==",
		"espacio":            good[:3] + " " + good[4:],
		"poll token como id": strings.Repeat("A", 43),
	}
	for name, id := range cases {
		if validID(id) {
			t.Errorf("%s: %q fue aceptado", name, id)
		}
	}
}

func TestValidIDRejectsNonCanonicalPadding(t *testing.T) {
	// 16 bytes -> 22 caracteres; el ultimo solo aporta 2 bits utiles. Un ultimo
	// caracter con bits de relleno distintos de cero decodifica igual pero no es canonico.
	raw := make([]byte, idBytes)
	canon := base64.RawURLEncoding.EncodeToString(raw) // 22 'A'
	if !validID(canon) {
		t.Fatal("id canonico rechazado")
	}
	if validID(canon[:21] + "B") {
		t.Fatal("id con relleno no canonico aceptado")
	}
}

func TestHashTokenIsStableAndHex(t *testing.T) {
	h := hashToken("abc")
	if h != hashToken("abc") || h == hashToken("abd") {
		t.Fatal("hash no determinista o sin sensibilidad")
	}
	if len(h) != 64 {
		t.Fatalf("longitud inesperada %d", len(h))
	}
}
