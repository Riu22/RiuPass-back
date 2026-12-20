-include .env
export

# En Mac/Windows (Docker Desktop) --network host no llega al host:
# usa host.docker.internal en lugar de localhost dentro de MIGRATE_URL.
MIGRATE_URL ?= $(DATABASE_URL)
MIGRATE = docker run --rm --network host -v "$(CURDIR)/migrations:/migrations" migrate/migrate -path=/migrations -database "$(MIGRATE_URL)"

.PHONY: up migrate-up migrate-down run test tidy

up:
	docker compose up -d

migrate-up:
	$(MIGRATE) up

migrate-down:
	$(MIGRATE) down 1

tidy:
	go mod tidy

run:
	go run ./cmd/server

test:
	go test ./...
