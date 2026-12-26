module github.com/GoreeCloud/relay/server

go 1.27.0

require (
	github.com/GoreeCloud/identity/integrations/oidc/accesstoken v0.0.0-20261226124434-66dc61020abe
	github.com/GoreeCloud/relay v0.0.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/jackc/pgx/v5 v5.13.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/GoreeCloud/relay => ../
