run:
	go run ./cmd/ms-go-auth

test:
	go test ./...

migrate-up:
	task migrate-up

migrate-status:
	task migrate-status

migrate-down:
	task migrate-down

.PHONY: erl-signup-unit
erl-signup-unit:
	GOFLAGS= GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go test -count=1 -tags erl_test_owner -run "SignupTarget|SignupPorts|RuntimeGuardRevoked|MaterialRedacted|SignedEmailRegistration|SignedFixtureSignup" ./pkg/erltest ./internal/usecase

.PHONY: erl-owner-unit
erl-owner-unit:
	GOFLAGS= GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go test -count=1 -tags erl_test_owner -run '^Test(LocalFixtureTransaction|OwnerChange|FixtureSignupRequiresCredential|FixtureSignupCompletion|SignedFixtureSignup|SignedEmailRegistration|SignupTarget|SignupPorts|RuntimeGuardRevoked|MaterialRedacted)$$' ./internal/usecase/fixture ./internal/infrastructure/persistence/postgres ./internal/usecase ./pkg/erltest

.PHONY: erl-student-unit
erl-student-unit:
	GOFLAGS= GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go test -race -count=1 -tags erl_student_test ./internal/transport/cli ./pkg/erltest

.PHONY: erl-student-absence-unit
erl-student-absence-unit:
	GOFLAGS= GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go test -count=1 -tags erl_student_test ./pkg/erlstudent ./internal/usecase/fixture

.PHONY: erl-student-owner-unit erl-student-owner-build
erl-student-owner-unit:
	GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go test -count=1 -tags erl_student_test ./pkg/erlstudent ./cmd/erl-student-owner
erl-student-owner-build:
	GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOCACHE="$(CURDIR)/.cache/go-build" go build -mod=readonly -trimpath -tags erl_student_test -o .cache/erl-student-owner ./cmd/erl-student-owner
