package unit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/example/auth-service/internal/domain"
	apihandlers "github.com/example/auth-service/internal/transport/http/api/v1/handlers"
	"github.com/example/auth-service/internal/usecase"
	res "github.com/example/auth-service/pkg/http"
)

type mockAuthService struct {
	startEmailCodeFn     func(context.Context, string, string, string) error
	startSignupFn        func(email, password string) error
	verifySignupFn       func(email, code string) (*domain.AuthUser, *usecase.Tokens, error)
	signInFn             func(email, password string) (*domain.AuthUser, *usecase.Tokens, error)
	refreshFn            func(token string) (*usecase.Tokens, error)
	revokeRefreshFn      func(token string) error
	getMeFn              func(userID string) (*usecase.AuthMe, error)
	startEmailChangeFn   func(userID, email string) (string, error)
	verifyEmailChangeFn  func(code string) (*domain.AuthUser, error)
	startPasswordResetFn func(email string) (string, error)
	finishPasswordFn     func(email, code, newPass string) error
	changePasswordFn     func(userID, oldPassword, newPassword string) error
	verifyTokenFn        func(token string) (*usecase.VerificationResult, error)
	oauthCallbackFn      func(provider, code string) (*domain.AuthUser, *usecase.Tokens, error)
	oauthStartFn         func(provider, returnTo string) (*usecase.OAuthStartResult, error)
	setPasswordFn        func(userID, newPassword string) error
}

func (m *mockAuthService) StartSignup(_ context.Context, _ string, email, password string) error {
	return m.startSignupFn(email, password)
}

func (m *mockAuthService) VerifySignup(_ context.Context, _ string, email, code string) (*domain.AuthUser, *usecase.Tokens, error) {
	return m.verifySignupFn(email, code)
}

func (m *mockAuthService) SignIn(_ context.Context, _ string, email, password string) (*domain.AuthUser, *usecase.Tokens, error) {
	return m.signInFn(email, password)
}

func (m *mockAuthService) OAuthStart(_ context.Context, _ string, provider, returnTo string) (*usecase.OAuthStartResult, error) {
	if m.oauthStartFn == nil {
		return nil, errors.New("not implemented")
	}
	return m.oauthStartFn(provider, returnTo)
}

func (m *mockAuthService) OAuthCallback(_ context.Context, _ string, provider, code, _ string) (*domain.AuthUser, *usecase.Tokens, error) {
	if m.oauthCallbackFn == nil {
		return nil, nil, errors.New("not implemented")
	}
	return m.oauthCallbackFn(provider, code)
}

func (m *mockAuthService) Refresh(_ context.Context, _ string, token string) (*usecase.Tokens, error) {
	return m.refreshFn(token)
}

func (m *mockAuthService) RevokeRefreshToken(_ context.Context, _ string, token string) error {
	if m.revokeRefreshFn == nil {
		return nil
	}
	return m.revokeRefreshFn(token)
}

func (m *mockAuthService) GetMe(_ context.Context, _ string, userID string) (*usecase.AuthMe, error) {
	if m.getMeFn == nil {
		return nil, errors.New("not implemented")
	}
	return m.getMeFn(userID)
}

func (m *mockAuthService) StartEmailChange(_ context.Context, _ string, userID, newEmail string) (string, error) {
	return m.startEmailChangeFn(userID, newEmail)
}

func (m *mockAuthService) VerifyEmailChange(_ context.Context, _ string, code string) (*domain.AuthUser, error) {
	return m.verifyEmailChangeFn(code)
}

func (m *mockAuthService) StartPasswordReset(_ context.Context, _ string, email string) (string, error) {
	return m.startPasswordResetFn(email)
}

func (m *mockAuthService) FinishPasswordReset(_ context.Context, _ string, email, code, newPassword string) error {
	return m.finishPasswordFn(email, code, newPassword)
}

func (m *mockAuthService) ChangePassword(_ context.Context, _ string, userID, oldPassword, newPassword string) error {
	if m.changePasswordFn == nil {
		return nil
	}
	return m.changePasswordFn(userID, oldPassword, newPassword)
}

func (m *mockAuthService) SetPassword(_ context.Context, _ string, userID, newPassword string) error {
	if m.setPasswordFn == nil {
		return nil
	}
	return m.setPasswordFn(userID, newPassword)
}

func (m *mockAuthService) ListIdentities(_ context.Context, _, _ string) ([]domain.AuthIdentity, error) {
	return nil, nil
}

func (m *mockAuthService) RemoveIdentity(_ context.Context, _, _, _, _ string) error {
	return nil
}

func (m *mockAuthService) VerifyToken(_ context.Context, _ string, token string) (*usecase.VerificationResult, error) {
	return m.verifyTokenFn(token)
}

// The existing handler test double fails closed for the email-code interface.
// Registration E2E uses real Auth; these methods do not authenticate test callers.
func (m *mockAuthService) StartEmailCode(ctx context.Context, purpose, email, origin string) error {
	if m.startEmailCodeFn != nil {
		return m.startEmailCodeFn(ctx, purpose, email, origin)
	}
	return errors.New("not implemented")
}
func (m *mockAuthService) VerifyEmailCode(context.Context, string, string, string) (string, error) {
	return "", errors.New("not implemented")
}
func (m *mockAuthService) CompleteEmailRegistration(context.Context, string, string, string) (*usecase.Tokens, error) {
	return nil, errors.New("not implemented")
}
func (m *mockAuthService) CompleteEmailReset(context.Context, string, string, string) error {
	return errors.New("not implemented")
}

// ensure interface compliance
var _ usecase.Service = (*mockAuthService)(nil)

func TestSignupStartSuccess(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		startSignupFn: func(email, password string) error {
			if email != "user@example.com" || password != "secret" {
				t.Fatalf("unexpected input: %s/%s", email, password)
			}
			return nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)

	body, _ := json.Marshal(map[string]string{"email": "user@example.com", "password": "secret"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	if err := h.SignupStart(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["message"] != "verification code sent" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestSignupStartFailure(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		startSignupFn: func(_, _ string) error {
			return echo.NewHTTPError(http.StatusBadRequest, "fail")
		},
	}
	h := apihandlers.NewAuthHandler(svc)

	body, _ := json.Marshal(map[string]string{"email": "bad", "password": "secret"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	_ = h.SignupStart(c)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp res.ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Error.Code != "signup_failed" {
		t.Fatalf("unexpected code: %s", resp.Error.Code)
	}
}

func TestSignInSuccess(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		signInFn: func(email, password string) (*domain.AuthUser, *usecase.Tokens, error) {
			if email != "user@example.com" || password != "secret" {
				t.Fatalf("unexpected credentials")
			}
			return &domain.AuthUser{ID: "u1", Email: email}, &usecase.Tokens{AccessToken: "a", RefreshToken: "r", ExpiresIn: 60}, nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"email": "user@example.com", "password": "secret"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	if err := h.SignIn(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestRefreshUnauthorized(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		refreshFn: func(_ string) (*usecase.Tokens, error) {
			return nil, errors.New("bad")
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"refresh_token": "invalid"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	_ = h.Refresh(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp res.ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Error.Code != "refresh_failed" {
		t.Fatalf("unexpected code: %s", resp.Error.Code)
	}
}

func TestRevokeRefreshNoContent(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		revokeRefreshFn: func(token string) error {
			if token != "refresh-token" {
				t.Fatalf("unexpected refresh token: %s", token)
			}
			return nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"refresh_token": "refresh-token"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	if err := h.RevokeRefresh(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestSignupVerifyError(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		verifySignupFn: func(_, _ string) (*domain.AuthUser, *usecase.Tokens, error) {
			return nil, nil, errors.New("verify fail")
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"email": "user@example.com", "code": "c"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	_ = h.SignupVerify(c)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestVerifyTokenSuccess(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		verifyTokenFn: func(token string) (*usecase.VerificationResult, error) {
			if token != "good" {
				t.Fatalf("unexpected token: %s", token)
			}
			return &usecase.VerificationResult{UserID: "u1", Email: "user@example.com", Claims: map[string]any{"role": "student"}}, nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"token": "good"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	if err := h.VerifyToken(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestVerifyTokenFailure(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		verifyTokenFn: func(_ string) (*usecase.VerificationResult, error) {
			return nil, errors.New("invalid_token")
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"token": "bad"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	_ = h.VerifyToken(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestEmailChangeStart(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		startEmailChangeFn: func(userID, email string) (string, error) {
			if userID != "u1" || email != "new@example.com" {
				t.Fatalf("unexpected input")
			}
			return "uuid-email", nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body, _ := json.Marshal(map[string]string{"new_email": "new@example.com"})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("user_id", "u1")

	if err := h.EmailChangeStart(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["message"] != "verification code sent to new email" {
		t.Fatalf("unexpected response: %#v", resp)
	}
}

func TestEmailChangeVerifyUsesCodeOnlyRequest(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		verifyEmailChangeFn: func(code string) (*domain.AuthUser, error) {
			if code != "email-code" {
				t.Fatalf("code = %q, want email-code", code)
			}
			return &domain.AuthUser{ID: "u1", Email: "new@example.com"}, nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)
	body := []byte(`{"code":"email-code"}`)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	if err := h.EmailChangeVerify(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp map[string]map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["data"]["email"] != "new@example.com" {
		t.Fatalf("unexpected response: %#v", resp)
	}
}

func TestPasswordResetHandlersKeepPublicContract(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		startPasswordResetFn: func(email string) (string, error) {
			if email != "user@example.com" {
				t.Fatalf("email = %q", email)
			}
			return "reset-uuid", nil
		},
		finishPasswordFn: func(email, code, newPassword string) error {
			if email != "user@example.com" || code != "reset-code" || newPassword != "NewPassword-123!" {
				t.Fatalf("unexpected finish input: %q, %q, %q", email, code, newPassword)
			}
			return nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)

	startReq := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"email":"user@example.com"}`))
	startReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	startRec := httptest.NewRecorder()
	if err := h.PasswordResetStart(e.NewContext(startReq, startRec)); err != nil {
		t.Fatalf("start handler error: %v", err)
	}
	if startRec.Code != http.StatusAccepted {
		t.Fatalf("start status = %d", startRec.Code)
	}
	var startResp map[string]map[string]string
	if err := json.Unmarshal(startRec.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("decode start response: %v", err)
	}
	if startResp["data"]["uuid"] != "reset-uuid" {
		t.Fatalf("unexpected start response: %#v", startResp)
	}

	finishReq := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"email":"user@example.com","code":"reset-code","new_password":"NewPassword-123!"}`))
	finishReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	finishRec := httptest.NewRecorder()
	if err := h.PasswordResetFinish(e.NewContext(finishReq, finishRec)); err != nil {
		t.Fatalf("finish handler error: %v", err)
	}
	if finishRec.Code != http.StatusOK {
		t.Fatalf("finish status = %d", finishRec.Code)
	}
	var finishResp map[string]map[string]string
	if err := json.Unmarshal(finishRec.Body.Bytes(), &finishResp); err != nil {
		t.Fatalf("decode finish response: %v", err)
	}
	if finishResp["data"]["status"] != "ok" {
		t.Fatalf("unexpected finish response: %#v", finishResp)
	}
}

func TestGetMe(t *testing.T) {
	e := echo.New()
	svc := &mockAuthService{
		getMeFn: func(userID string) (*usecase.AuthMe, error) {
			if userID != "u1" {
				t.Fatalf("unexpected user id: %s", userID)
			}
			return &usecase.AuthMe{
				UserID:            "u1",
				Email:             "a****@***e.com",
				PasswordUpdatedAt: timePtr(mustParseTime("2026-02-28T17:39:12Z")),
			}, nil
		},
	}
	h := apihandlers.NewAuthHandler(svc)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("user_id", "u1")

	if err := h.GetMe(c); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	data, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("unexpected payload: %#v", resp)
	}
	if data["email"] != "a****@***e.com" {
		t.Fatalf("unexpected masked email: %#v", data["email"])
	}
}

func mustParseTime(value string) (result time.Time) {
	result, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return result
}

func timePtr(value time.Time) *time.Time { return &value }

func TestEmailRegistrationStartReturnsMachineReadableState(t *testing.T) {
	for _, tt := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"code sent", nil, http.StatusAccepted, "email_verification_required"},
		{"existing account", usecase.ErrEmailAlreadyRegistered, http.StatusConflict, "email_already_registered"},
		{"rate limited", usecase.ErrEmailCodeRateLimited, http.StatusTooManyRequests, "email_code_rate_limited"},
		{"internal detail hidden", errors.New("internal-only detail"), http.StatusBadRequest, "code_failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := echo.New()
			req := httptest.NewRequest(http.MethodPost, "/auth/code/registration/start", strings.NewReader(`{"email":"student@example.test"}`))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.SetParamNames("purpose")
			c.SetParamValues("registration")
			svc := &mockAuthService{startEmailCodeFn: func(context.Context, string, string, string) error { return tt.err }}
			if err := apihandlers.NewAuthHandler(svc).EmailCodeStart(c); err != nil {
				t.Fatal(err)
			}
			var body struct {
				Code  string    `json:"code"`
				Error res.Error `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tt.status || (body.Code != tt.code && body.Error.Code != tt.code) || strings.Contains(rec.Body.String(), "internal-only detail") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestEmailResetStartDoesNotRevealEligibilityOrCooldown(t *testing.T) {
	for _, failure := range []error{nil, errors.New("verification throttled"), errors.New("mail delivery failed")} {
		e := echo.New()
		svc := &mockAuthService{startEmailCodeFn: func(context.Context, string, string, string) error { return failure }}
		handler := apihandlers.NewAuthHandler(svc)
		req := httptest.NewRequest(http.MethodPost, "/code/reset/start", strings.NewReader(`{"email":"reset@example.test"}`))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("purpose")
		c.SetParamValues("reset")
		if err := handler.EmailCodeStart(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 202 || strings.TrimSpace(rec.Body.String()) != `{"message":"If eligible, a verification code has been sent"}` {
			t.Fatal("reset start reveals eligibility or delivery outcome")
		}
	}
}
