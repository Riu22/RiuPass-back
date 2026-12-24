// devclient: cliente de linea de comandos SOLO PARA DESARROLLO. Genera claves,
// se registra, hace login y guarda/restaura el backup de recuperacion contra el
// servidor. Sirve como especificacion ejecutable del protocolo para el cliente
// Flutter. Guarda las claves privadas en claro en ./.devclient/ (no lo uses con
// datos reales).
//
//	go run ./cmd/devclient register alice
//	go run ./cmd/devclient login alice
//	go run ./cmd/devclient backup-put alice                 # imprime la Recovery Key
//	go run ./cmd/devclient backup-restore alice <recovery-key>
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"riupass/internal/authcrypto"
)

type state struct {
	Alias        string `json:"alias"`
	EdSeed       []byte `json:"ed25519_seed"`
	X25519Priv   []byte `json:"x25519_priv"`
	DevicePriv   []byte `json:"device_priv"`
	DeviceID     string `json:"device_id"`
	RefreshToken string `json:"refresh_token"`
}

type session struct {
	DeviceID     string `json:"device_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

func main() {
	server := flag.String("server", "http://localhost:8080", "URL base del servidor")
	flag.Parse()
	if flag.NArg() < 2 || flag.NArg() > 3 {
		fmt.Fprintln(os.Stderr, "uso: devclient [-server URL] register|login|backup-put <alias>")
		fmt.Fprintln(os.Stderr, "     devclient [-server URL] backup-restore <alias> <recovery-key>")
		os.Exit(2)
	}
	cmd, alias := flag.Arg(0), flag.Arg(1)

	var err error
	switch cmd {
	case "register":
		err = register(*server, alias)
	case "login":
		err = login(*server, alias)
	case "backup-put":
		err = backupPut(*server, alias)
	case "backup-restore":
		if flag.NArg() != 3 {
			err = errors.New("backup-restore necesita la Recovery Key como tercer argumento")
		} else {
			err = backupRestore(*server, alias, flag.Arg(2))
		}
	default:
		err = fmt.Errorf("comando desconocido %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func register(server, alias string) error {
	edSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(edSeed); err != nil {
		return err
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := []byte(edPriv.Public().(ed25519.PublicKey))

	curve := ecdh.X25519()
	xPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	devPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	xPub, devPub := xPriv.PublicKey().Bytes(), devPriv.PublicKey().Bytes()

	req := map[string]any{
		"alias":                alias,
		"identity_x25519_pub":  xPub,
		"identity_ed25519_pub": edPub,
		"proof":                ed25519.Sign(edPriv, authcrypto.RegisterMessage(alias, xPub, edPub, devPub)),
		"device": map[string]any{
			"platform":         "desktop",
			"name":             "devclient",
			"device_pub_key":   devPub,
			"device_signature": ed25519.Sign(edPriv, authcrypto.DeviceMessage(edPub, devPub)),
		},
	}
	var sess session
	if err := call(http.MethodPost, server+"/v1/auth/register", "", req, &sess); err != nil {
		return err
	}
	st := state{
		Alias: alias, EdSeed: edSeed, X25519Priv: xPriv.Bytes(), DevicePriv: devPriv.Bytes(),
		DeviceID: sess.DeviceID, RefreshToken: sess.RefreshToken,
	}
	if err := save(st); err != nil {
		return err
	}
	fmt.Println("registrado. device_id:", sess.DeviceID)
	return whoami(server, sess.AccessToken)
}

func login(server, alias string) error {
	st, err := load(alias)
	if err != nil {
		return err
	}
	sess, err := authenticate(server, &st)
	if err != nil {
		return err
	}
	fmt.Println("login correcto")
	return whoami(server, sess.AccessToken)
}

// authenticate hace el login por desafio-firma con el dispositivo ya registrado
// y guarda el nuevo refresh token.
func authenticate(server string, st *state) (session, error) {
	edPriv := ed25519.NewKeyFromSeed(st.EdSeed)
	devPriv, err := ecdh.X25519().NewPrivateKey(st.DevicePriv)
	if err != nil {
		return session{}, err
	}

	// 1. Desafio
	var ch struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       []byte `json:"nonce"`
	}
	if err := call(http.MethodPost, server+"/v1/auth/challenge", "", map[string]any{"alias": st.Alias}, &ch); err != nil {
		return session{}, err
	}

	// 2. Firma del desafio, ligada al dispositivo
	sig := ed25519.Sign(edPriv, authcrypto.LoginMessage(st.Alias, ch.Nonce, devPriv.PublicKey().Bytes()))

	// 3. Login con el dispositivo ya registrado
	var sess session
	err = call(http.MethodPost, server+"/v1/auth/login", "", map[string]any{
		"alias":        st.Alias,
		"challenge_id": ch.ChallengeID,
		"signature":    sig,
		"device_id":    st.DeviceID,
	}, &sess)
	if err != nil {
		return session{}, err
	}
	st.RefreshToken = sess.RefreshToken
	return sess, save(*st)
}

func whoami(server, token string) error {
	var me map[string]any
	if err := call(http.MethodGet, server+"/v1/me", token, nil, &me); err != nil {
		return err
	}
	fmt.Printf("/v1/me -> id=%v alias=%v\n", me["id"], me["alias"])
	return nil
}

// ---------------------------------------------------------------------------
// Backup de recuperacion
//
// Formato de referencia (v1) que el cliente Flutter puede replicar u optar por
// otro: el servidor solo ve un blob opaco y un JSON de parametros.
//
//	Recovery Key : 32 bytes aleatorios, mostrados en base32 (grupos de 4)
//	clave        : HKDF-SHA256(secret=RecoveryKey, salt=salt, info=backupInfo) -> 32 B
//	blob         : nonce(12) || AES-256-GCM(clave, nonce, plano, aad=backupInfo)
//	plano        : JSON con las claves privadas de identidad
//
// Si se anade una contrasena maestra (SRS 5.1), la clave de entrada pasaria por
// Argon2id antes del HKDF y sus costes irian en kdf_params.
// ---------------------------------------------------------------------------

const (
	backupInfo    = "riupass/v1/recovery-backup"
	backupFormat  = 1
	recoveryBytes = 32
)

type backupPlain struct {
	Ed25519Seed []byte `json:"ed25519_seed"`
	X25519Priv  []byte `json:"x25519_priv"`
}

type backupResp struct {
	Blob      []byte          `json:"blob"`
	KDFParams json.RawMessage `json:"kdf_params"`
	Version   int             `json:"version"`
	Revision  int64           `json:"revision"`
}

type kdfParams struct {
	KDF  string `json:"kdf"`
	AEAD string `json:"aead"`
	Salt []byte `json:"salt"`
}

var recoveryEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

func formatRecoveryKey(raw []byte) string {
	s := recoveryEnc.EncodeToString(raw)
	var parts []string
	for len(s) > 0 {
		n := min(4, len(s))
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return strings.Join(parts, "-")
}

func parseRecoveryKey(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	raw, err := recoveryEnc.DecodeString(s)
	// 52 caracteres base32 son 260 bits pero la clave tiene 256: los 4 ultimos bits
	// del ultimo caracter son relleno y el decodificador los ignora. Exigimos la
	// forma canonica (re-codificar y comparar) para que cada clave tenga un unico
	// texto valido.
	if err != nil || len(raw) != recoveryBytes || recoveryEnc.EncodeToString(raw) != s {
		return nil, errors.New("Recovery Key con formato invalido")
	}
	return raw, nil
}

func newAEAD(recoveryKey, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, recoveryKey, salt, backupInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func backupPut(server, alias string) error {
	st, err := load(alias)
	if err != nil {
		return err
	}
	sess, err := authenticate(server, &st)
	if err != nil {
		return err
	}

	// Recovery Key y sal nuevas en cada backup (rotar la clave = guardar de nuevo).
	rk := make([]byte, recoveryBytes)
	salt := make([]byte, 16)
	if _, err := rand.Read(rk); err != nil {
		return err
	}
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	aead, err := newAEAD(rk, salt)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(backupPlain{Ed25519Seed: st.EdSeed, X25519Priv: st.X25519Priv})
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	blob := aead.Seal(nonce, nonce, plain, []byte(backupInfo)) // nonce || ciphertext

	// Revision actual (404 = no hay backup todavia -> crear con expected 0).
	var expected int64
	var cur backupResp
	switch err := call(http.MethodGet, server+"/v1/recovery/backup", sess.AccessToken, nil, &cur); {
	case err == nil:
		expected = cur.Revision
	case isStatus(err, http.StatusNotFound):
	default:
		return err
	}

	var res struct {
		Revision int64 `json:"revision"`
	}
	err = call(http.MethodPut, server+"/v1/recovery/backup", sess.AccessToken, map[string]any{
		"blob":              blob,
		"kdf_params":        kdfParams{KDF: "hkdf-sha256", AEAD: "aes-256-gcm", Salt: salt},
		"version":           backupFormat,
		"expected_revision": expected,
	}, &res)
	if err != nil {
		return err
	}
	fmt.Printf("backup guardado (revision %d, %d bytes)\n", res.Revision, len(blob))
	fmt.Println()
	fmt.Println("RECOVERY KEY (solo se muestra ahora; guardala fuera de la app):")
	fmt.Println("  " + formatRecoveryKey(rk))
	return nil
}

func backupRestore(server, alias, recoveryKey string) error {
	st, err := load(alias)
	if err != nil {
		return err
	}
	rk, err := parseRecoveryKey(recoveryKey)
	if err != nil {
		return err
	}
	// En el flujo real de recuperacion esto se hara desde un dispositivo limpio y
	// sin sesion previa; aqui reutilizamos el login para probar el ida y vuelta.
	sess, err := authenticate(server, &st)
	if err != nil {
		return err
	}

	var b backupResp
	if err := call(http.MethodGet, server+"/v1/recovery/backup", sess.AccessToken, nil, &b); err != nil {
		return err
	}
	var p kdfParams
	if err := json.Unmarshal(b.KDFParams, &p); err != nil {
		return fmt.Errorf("kdf_params ilegibles: %w", err)
	}
	aead, err := newAEAD(rk, p.Salt)
	if err != nil {
		return err
	}
	if len(b.Blob) < aead.NonceSize() {
		return errors.New("blob demasiado corto")
	}
	nonce, ct := b.Blob[:aead.NonceSize()], b.Blob[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, []byte(backupInfo))
	if err != nil {
		return errors.New("no se pudo descifrar: Recovery Key incorrecta o backup alterado")
	}
	var got backupPlain
	if err := json.Unmarshal(plain, &got); err != nil {
		return err
	}
	if !bytes.Equal(got.Ed25519Seed, st.EdSeed) || !bytes.Equal(got.X25519Priv, st.X25519Priv) {
		return errors.New("el backup se descifra pero las claves no coinciden con las locales")
	}
	fmt.Printf("OK: backup (revision %d) descifrado; las claves coinciden con las locales\n", b.Revision)
	return nil
}

// ---------------------------------------------------------------------------
// HTTP y estado local
// ---------------------------------------------------------------------------

type httpError struct {
	Status int
	Msg    string
}

func (e *httpError) Error() string { return e.Msg }

func isStatus(err error, status int) bool {
	var he *httpError
	return errors.As(err, &he) && he.Status == status
}

func call(method, url, token string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &httpError{
			Status: resp.StatusCode,
			Msg:    fmt.Sprintf("%s %s -> %d: %s", method, url, resp.StatusCode, bytes.TrimSpace(data)),
		}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func statePath(alias string) string { return filepath.Join(".devclient", alias+".json") }

func save(st state) error {
	if err := os.MkdirAll(".devclient", 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statePath(st.Alias), b, 0o600)
}

func load(alias string) (state, error) {
	var st state
	b, err := os.ReadFile(statePath(alias))
	if err != nil {
		return st, fmt.Errorf("no hay claves locales para %q (¿has hecho register?): %w", alias, err)
	}
	return st, json.Unmarshal(b, &st)
}
