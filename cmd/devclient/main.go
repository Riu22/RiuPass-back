// devclient: cliente de linea de comandos SOLO PARA DESARROLLO. Genera claves,
// se registra y hace login contra el servidor, y sirve como especificacion
// ejecutable del protocolo para el cliente Flutter. Guarda las claves privadas en
// claro en ./.devclient/ (no lo uses con datos reales).
//
//	go run ./cmd/devclient register alice
//	go run ./cmd/devclient login alice
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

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
	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "uso: devclient [-server URL] register|login <alias>")
		os.Exit(2)
	}
	cmd, alias := flag.Arg(0), flag.Arg(1)

	var err error
	switch cmd {
	case "register":
		err = register(*server, alias)
	case "login":
		err = login(*server, alias)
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
	edPriv := ed25519.NewKeyFromSeed(st.EdSeed)
	devPriv, err := ecdh.X25519().NewPrivateKey(st.DevicePriv)
	if err != nil {
		return err
	}

	// 1. Desafio
	var ch struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       []byte `json:"nonce"`
	}
	if err := call(http.MethodPost, server+"/v1/auth/challenge", "", map[string]any{"alias": alias}, &ch); err != nil {
		return err
	}

	// 2. Firma del desafio, ligada al dispositivo
	sig := ed25519.Sign(edPriv, authcrypto.LoginMessage(alias, ch.Nonce, devPriv.PublicKey().Bytes()))

	// 3. Login con el dispositivo ya registrado
	var sess session
	err = call(http.MethodPost, server+"/v1/auth/login", "", map[string]any{
		"alias":        alias,
		"challenge_id": ch.ChallengeID,
		"signature":    sig,
		"device_id":    st.DeviceID,
	}, &sess)
	if err != nil {
		return err
	}
	st.RefreshToken = sess.RefreshToken
	if err := save(st); err != nil {
		return err
	}
	fmt.Println("login correcto")
	return whoami(server, sess.AccessToken)
}

func whoami(server, token string) error {
	var me map[string]any
	if err := call(http.MethodGet, server+"/v1/me", token, nil, &me); err != nil {
		return err
	}
	fmt.Printf("/v1/me -> id=%v alias=%v\n", me["id"], me["alias"])
	return nil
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
		return fmt.Errorf("%s %s -> %d: %s", method, url, resp.StatusCode, bytes.TrimSpace(data))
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
