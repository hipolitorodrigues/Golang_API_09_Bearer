/*
👤 Testes unitários do pacote internal/auth (senhas bcrypt, JWT estrito e context).
*/
package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestPasswordHashAndLimits(t *testing.T) {
	hash, err := HashPassword("SenhaForte123!")
	if err != nil {
		t.Fatalf("HashPassword falhou: %v", err)
	}
	if !CheckPassword(hash, "SenhaForte123!") {
		t.Fatal("CheckPassword deveria aceitar a senha correta")
	}
	if CheckPassword(hash, "SenhaErrada123!") {
		t.Fatal("CheckPassword deveria rejeitar senha incorreta")
	}
	DummyCompare("inexistente")
	DummyCompare(strings.Repeat("a", 100))

	tests := []struct {
		name     string
		password string
		wantErr  error
	}{
		{name: "curta demais", password: "1234567", wantErr: ErrPasswordTooShort},
		{name: "exatamente 8 caracteres", password: "12345678", wantErr: nil},
		{name: "exatamente 72 bytes", password: strings.Repeat("a", 72), wantErr: nil},
		{name: "acima de 72 bytes", password: strings.Repeat("a", 73), wantErr: ErrPasswordTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePassword(tc.password); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidatePassword(%s) = %v; esperado %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestJWTGenerateAndParse(t *testing.T) {
	secret := []byte("segredo-de-teste-com-mais-de-32-bytes-123456")
	ConfigureJWT(secret, "cars-api", "cars-api-clients", time.Hour)

	want := Principal{UserID: 7, Username: "maria", Role: "editor"}
	token, exp, err := GenerateToken(want)
	if err != nil {
		t.Fatalf("GenerateToken falhou: %v", err)
	}
	if exp.Before(time.Now().UTC()) {
		t.Fatal("expiração deveria estar no futuro")
	}

	got, err := ParseToken(token)
	if err != nil {
		t.Fatalf("ParseToken falhou: %v", err)
	}
	if got != want {
		t.Fatalf("Principal = %+v; esperado %+v", got, want)
	}
}

func TestJWTRejectsInvalidTokens(t *testing.T) {
	secret := []byte("segredo-de-teste-com-mais-de-32-bytes-123456")
	otherSecret := []byte("outro-segredo-diferente-com-32-bytes-999999")
	ConfigureJWT(secret, "cars-api", "cars-api-clients", time.Hour)

	validClaims := CustomClaims{
		Username: "ana",
		Role:     "admin",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "cars-api",
			Audience:  jwt.ClaimStrings{"cars-api-clients"},
			Subject:   "1",
			ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(5 * time.Minute)),
		},
	}

	wrongSecretToken, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims).SignedString(otherSecret)

	expiredClaims := validClaims
	expiredClaims.ExpiresAt = jwt.NewNumericDate(time.Now().UTC().Add(-2 * time.Minute))
	expiredToken, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, expiredClaims).SignedString(secret)

	wrongIssuerClaims := validClaims
	wrongIssuerClaims.Issuer = "outro-issuer"
	wrongIssuerToken, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongIssuerClaims).SignedString(secret)

	wrongAudClaims := validClaims
	wrongAudClaims.Audience = jwt.ClaimStrings{"outra-audience"}
	wrongAudToken, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongAudClaims).SignedString(secret)

	wrongAlgToken, _ := jwt.NewWithClaims(jwt.SigningMethodHS384, validClaims).SignedString(secret)
	noneToken, _ := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims).SignedString(jwt.UnsafeAllowNoneSignatureType)

	tests := []struct {
		name  string
		token string
	}{
		{name: "vazio", token: ""},
		{name: "malformado", token: "nao.e.um.jwt"},
		{name: "segredo errado", token: wrongSecretToken},
		{name: "expirado", token: expiredToken},
		{name: "issuer errado", token: wrongIssuerToken},
		{name: "audience errada", token: wrongAudToken},
		{name: "algoritmo HS384", token: wrongAlgToken},
		{name: "algoritmo none", token: noneToken},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseToken(tc.token); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("ParseToken(%s) erro = %v; esperado ErrInvalidToken", tc.name, err)
			}
		})
	}
}

func TestPrincipalContext(t *testing.T) {
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("contexto vazio deveria retornar ok=false")
	}
	want := Principal{UserID: 3, Username: "joao", Role: "viewer"}
	got, ok := PrincipalFromContext(WithPrincipal(context.Background(), want))
	if !ok || got != want {
		t.Fatalf("PrincipalFromContext = (%+v, %v); esperado (%+v, true)", got, ok, want)
	}
}
