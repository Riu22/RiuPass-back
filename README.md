# RiuPass API (Go)

Primera fase del backend: capa de datos (usuarios y dispositivos) + registro y login.

## Arrancar

```bash
cp .env.example .env        # edita JWT_SECRET
docker compose up -d        # postgres, redis, minio (tu compose)
go mod tidy                 # descarga dependencias y genera go.sum
make migrate-up             # aplica migrations/
make test                   # tests de la criptografia de auth
make run                    # servidor en :8080
```

Prueba de humo sin Flutter:

```bash
go run ./cmd/devclient register alice   # crea cuenta + dispositivo, llama a /v1/me
go run ./cmd/devclient login alice      # desafio-firma + /v1/me
```

## Protocolo de autenticacion

No hay contrasenas. La identidad es un par **Ed25519** generado en el cliente; el
servidor solo guarda la clave publica y verifica firmas. Los mensajes firmados
estan definidos en `internal/authcrypto` (prefijo de dominio + campos con
longitud). `[]byte` viaja como base64 estandar en el JSON.

**Registro** `POST /v1/auth/register`
El cliente genera: identidad (X25519 + Ed25519) y clave de dispositivo (X25519).
Envia el alias, las claves publicas, `proof` (firma de `RegisterMessage`) y el
dispositivo con su `device_signature` (firma de `DeviceMessage`).

**Login** (el dispositivo ya esta registrado, p. ej. tras caducar el refresh)
1. `POST /v1/auth/challenge {alias}` -> `{challenge_id, nonce}` (un solo uso, 60 s;
   responde igual exista o no el alias).
2. El cliente firma `LoginMessage(alias, nonce, device_pub_key)`.
3. `POST /v1/auth/login {alias, challenge_id, signature, device_id}`.
   Para un dispositivo **nuevo** se envia `device: {...}` en lugar de `device_id`.

Cualquier fallo de login devuelve 401 generico.

**Sesion**: `access_token` (JWT 15 min) + `refresh_token` opaco de un solo uso
(`POST /v1/auth/refresh`, se rota en cada canje; caduca por inactividad).

| Metodo | Ruta | Auth |
|---|---|---|
| GET | `/v1/auth/alias/{alias}` | no (limite 10/min por IP) |
| POST | `/v1/auth/register`, `/challenge`, `/login`, `/refresh` | no |
| POST | `/v1/auth/logout` | si |
| GET | `/v1/me` | si |
| GET | `/v1/devices` | si |
| DELETE | `/v1/devices/{id}` | si (revocacion inmediata) |

## Notas

- Rate limiting por IP en memoria (`httprate`): con varias instancias hay que pasar
  a contadores en Redis. `LimitByIP` confia en `X-Forwarded-For`: en produccion,
  detras de un proxy que sobrescriba esa cabecera.
- Revocar un dispositivo borra tambien su cola de mensajes pendientes.
- El nuevo dispositivo por login con firma de identidad asume que la clave privada
  ya la tiene (por vinculacion QR o recuperacion); esos flujos llegan en la Fase 2.
