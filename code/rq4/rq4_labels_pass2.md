# RQ4 labels — Claude, second pass with source diffs (to be checked by a second rater)

Summary: Y = 30, N = 48, ? = 2 of 80.

For each fix: did a REMOVED test line assert the vulnerable behaviour that the fix removes? Write Y / N / ? after 'Label:'.

## 1. GHSA-qwrj-9hmp-gpxh | Go github.com/flyteorg/flyteadmin | CWE-298, CWE-613 (authn / authz / session)

https://github.com/flyteorg/flyteadmin/commit/a1ec282d02706e074bc4986fd0412e5da3b9d00a

FlyteAdmin Insufficient AccessToken Expiration Check

What the fix changed in the source:
```
--- auth/authzserver/resource_server.go
- 	raw, err := r.signatureVerifier.VerifySignature(ctx, tokenStr)
- 	claimsRaw := map[string]interface{}{}
- 	if err = json.Unmarshal(raw, &claimsRaw); err != nil {
- 		return nil, fmt.Errorf("failed to unmarshal user info claim into UserInfo type. Error: %w", err)
- 	return verifyClaims(sets.NewString(append(r.allowedAudience, expectedAudience)...), claimsRaw)
+ 	jwtgo "github.com/golang-jwt/jwt/v4"
+ 	_, err := r.signatureVerifier.VerifySignature(ctx, tokenStr)
+ 	t, _, err := jwtgo.NewParser().ParseUnverified(tokenStr, jwtgo.MapClaims{})
+ 	if err != nil {
+ 		return nil, fmt.Errorf("failed to parse token: %v", err)
+ 	}
+ 	if err = t.Claims.Valid(); err != nil {
+ 		return nil, fmt.Errorf("failed to validate token: %v", err)
+ 	return verifyClaims(sets.NewString(append(r.allowedAudience, expectedAudience)...), t.Claims.(jwtgo.MapClaims))
```
Removed test lines:
```
auth/authzserver/resource_server_test.go: assert.Error(t, err)
```
Added test lines:
```
auth/authzserver/resource_server_test.go: if err != nil {
auth/authzserver/resource_server_test.go: if !assert.NoError(t, err) {
auth/authzserver/resource_server_test.go: t.FailNow()
auth/authzserver/resource_server_test.go: if !assert.NoError(t, err) {
auth/authzserver/resource_server_test.go: t.FailNow()
auth/authzserver/resource_server_test.go: if !assert.Error(t, err) {
auth/authzserver/resource_server_test.go: t.FailNow()
auth/authzserver/resource_server_test.go: assert.Contains(t, err.Error(), "failed to verify id token signature")
auth/authzserver/resource_server_test.go: if !assert.NoError(t, err) {
auth/authzserver/resource_server_test.go: t.FailNow()
auth/authzserver/resource_server_test.go: if !assert.NoError(t, err) {
auth/authzserver/resource_server_test.go: t.FailNow()
```
Label: N — removed line asserted an error (the safe outcome); the test was restructured

## 2. GHSA-q82r-2j7m-9rv4 | Go github.com/go-acme/lego | CWE-319 (crypto / protocol / config)

https://github.com/go-acme/lego/commit/238454b5f74f3cfcbb244ff0d0dc914a4ad44b96

github.com/go-acme/lego/v4/acme/api does not enforce HTTPS

What the fix changed in the source:
```
--- acme/api/internal/sender/sender.go
+ 	client.Transport = newHTTPSOnly(client)
+ type httpsOnly struct {
+ 	rt http.RoundTripper
+ }
+ func newHTTPSOnly(client *http.Client) *httpsOnly {
+ 	if client.Transport == nil {
+ 		return &httpsOnly{rt: http.DefaultTransport}
+ 	}
+ 	return &httpsOnly{rt: client.Transport}
+ }
+ func (r *httpsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
+ 	if req.URL.Scheme != "https" {
+ 		return nil, fmt.Errorf("HTTPS is required: %s", req.URL)
+ 	}
+ 	return r.rt.RoundTrip(req)
+ }
--- platform/tester/api.go
- 			serverURL := fmt.Sprintf("http://%s", req.Context().Value(http.LocalAddrContextKey))
+ 			serverURL := fmt.Sprintf("https://%s", req.Context().Value(http.LocalAddrContextKey))
--- platform/tester/servermock/builder.go
+ func (b *Builder[T]) BuildHTTPS(t *testing.T) (T, *http.Client) {
+ 	t.Helper()
+ 	server := httptest.NewTLSServer(b.mux)
+ 	t.Cleanup(server.Close)
+ 	client, err := b.clientBuilder(server)
+ 	require.NoError(t, err)
+ 	return client, server.Client()
+ }
```
Removed test lines:
```
acme/api/internal/nonces/nonce_manager_test.go: if err != nil {
acme/api/internal/secure/jws_test.go: if err != nil {
```
Added test lines:
```
acme/api/internal/sender/sender_test.go: require.ErrorContains(t, err, "HTTPS is required: http://")
certificate/renewal_test.go: if test.timeout != 0 {
```
Label: N — removed lines are error checks, not expectations of plain HTTP

## 3. GHSA-f4cf-9rvr-2rcx | Go github.com/zitadel/zitadel | CWE-497 (information exposure)

https://github.com/zitadel/zitadel/commit/826039c6208fe71df57b3a94c982b5ac5b0af12c

Zitadel Discloses the Total Number of Instance Users

What the fix changed in the source:
```
--- internal/query/user.go
- 	"slices"
- func usersCheckPermission(ctx context.Context, users *Users, permissionCheck domain.PermissionCheck) {
- 	users.Users = slices.DeleteFunc(users.Users,
- 		func(user *User) bool {
- 			return userCheckPermission(ctx, user.ResourceOwner, user.ID, permissionCheck) != nil
- 		},
- 	)
- }
- 	permissionCheckV2 := PermissionV2(ctx, permissionCheck)
- 	if permissionCheck != nil && !authz.GetFeatures(ctx).PermissionCheckV2 {
- 		usersCheckPermission(ctx, users, permissionCheck)
- 	}
+ 	permissionCheckV2 := permissionCheck != nil
```
Removed test lines:
```
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: if err != nil {
internal/api/grpc/user/v2/integration_test/query_test.go: require.NoError(t, err)
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{ // human user should return itself when calling ListUsers() even if it has no permissions
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
internal/api/grpc/user/v2/integration_test/query_test.go: want: &user.ListUsersResponse{
```
Added test lines:
```
internal/api/grpc/user/v2beta/integration_test/query_test.go: require.EventuallyWithT(t1, func(ttt *assert.CollectT) {
internal/api/grpc/user/v2beta/integration_test/query_test.go: require.Error(ttt, err)
internal/api/grpc/user/v2beta/integration_test/query_test.go: require.NoError(ttt, err)
internal/api/grpc/user/v2beta/integration_test/query_test.go: require.Len(ttt, tc.want.Result, len(infos))
internal/api/grpc/user/v2beta/integration_test/query_test.go: if assert.Len(ttt, got.Result, len(tc.want.Result)) {
internal/api/grpc/user/v2beta/integration_test/query_test.go: if tc.want.Result[i] == nil {
internal/api/grpc/user/v2beta/integration_test/query_test.go: if human := tc.want.Result[i].GetHuman(); human != nil {
internal/api/grpc/user/v2beta/integration_test/query_test.go: if tc.want.Result[i].GetHuman().GetPasswordChanged() != nil {
internal/api/grpc/user/v2beta/integration_test/query_test.go: if tc.want.Result[i] == nil {
internal/api/grpc/user/v2beta/integration_test/query_test.go: assert.EqualExportedValues(ttt, got.Result[i], tc.want.Result[i])
```
Label: Y — fix moves the permission filter into the query; old expected responses reflect totals counted before filtering   [revised with source diff]

## 4. GHSA-vfp3-v2gw-7wfq | Go github.com/labstack/echo/v5 | CWE-22 (input validation / injection)

https://github.com/labstack/echo/commit/8d1ae9d3360a71672418856d58753af25f2c3986

Echo: Encoded slash (%2F) bypasses route-level protection and exposes static files

What the fix changed in the source:
```
--- echo.go
- 		name := filepath.ToSlash(filepath.Clean(strings.TrimPrefix(p, "/")))
+ 	"path"
+ 	"github.com/labstack/echo/v5/internal/pathutil"
+ 			if pathutil.HasEncodedPathSeparator(p) {
+ 				return NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound)).
+ 					Wrap(fmt.Errorf("rejected encoded path separator in static path %q", p))
+ 			}
+ 		name := path.Clean(strings.TrimPrefix(p, "/"))
--- internal/pathutil/pathutil.go
+ package pathutil
+ func HasEncodedPathSeparator(s string) bool {
+ 	for i := 0; i+2 < len(s); i++ {
+ 		if s[i] != '%' {
+ 			continue
+ 		}
+ 		switch {
+ 		case s[i+1] == '2' && (s[i+2] == 'f' || s[i+2] == 'F'): // %2F
+ 			return true
+ 		case s[i+1] == '5' && (s[i+2] == 'c' || s[i+2] == 'C'): // %5C
+ 			return true
+ 		}
+ 	}
+ 	return false
+ }
--- middleware/static.go
+ 	"github.com/labstack/echo/v5/internal/pathutil"
+ 				if pathutil.HasEncodedPathSeparator(p) {
+ 					return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound)).
+ 						Wrap(fmt.Errorf("rejected encoded path separator in static path %q", p))
+ 				}
```
Removed test lines:
```
echo_test.go: expectStatus:         http.StatusMovedPermanently,
echo_test.go: expectHeaderLocation: "/open.redirect.hackercom/../", // location starting with `//open` would be very bad
echo_test.go: expectBodyStartsWith: "",
```
Added test lines:
```
echo_test.go: expectStatus:         http.StatusNotFound,
echo_test.go: expectHeaderLocation: "",
echo_test.go: expectBodyStartsWith: "{\"message\":\"Not Found\"}\n",
internal/pathutil/pathutil_test.go: for s, want := range map[string]bool{
internal/pathutil/pathutil_test.go: assert.Equal(t, want, HasEncodedPathSeparator(s), "input=%q", s)
middleware/static_test.go: {"/files/index.html", http.StatusOK},
middleware/static_test.go: {"/files/admin%2Fsecret.txt", http.StatusNotFound},
middleware/static_test.go: {"/files/admin%5Csecret.txt", http.StatusNotFound},
middleware/static_test.go: assert.Equal(t, tc.wantCode, rec.Code, "GET %s", tc.target)
middleware/static_test.go: assert.NotContains(t, rec.Body.String(), "TOP-SECRET", "GET %s leaked protected file", tc.target)
static_encoded_separator_test.go: {"/admin/secret.txt", http.StatusForbidden, "denied"}, // protected route fires
static_encoded_separator_test.go: {"/admin%2Fsecret.txt", http.StatusNotFound, ""},      // encoded slash rejected, no disclosure
```
Label: Y — old test expected a 301 redirect for an encoded-path request; after the fix it is rejected with 404

## 5. GHSA-r5jh-q2mw-gcx4 | Go github.com/fission/fission | CWE-41 (other / unspecified)

https://github.com/fission/fission/commit/5aac6f0bcdf840e28f3f06c846ca7ae1866b3957

Fission: SanitizeFilePath lexical HasPrefix bypass permits sibling-directory escape

What the fix changed in the source:
```
--- pkg/utils/backoff.go
- package utils
- import (
- 	"fmt"
- 	"time"
- )
- const (
- 	DefaultInitialInterval = 500 * time.Millisecond
- 	DefaultMultiplier      = 1.5
- 	DefaultMaxInterval     = 300 * time.Second
- 	DefaultMaxCount        = 30
- )
- type backoff struct {
- 	InitialInterval time.Duration
- 	MaxInterval time.Duration
- 	Multiplier float64
--- pkg/utils/informer.go
- 	"github.com/fission/fission/pkg/generated/clientset/versioned"
- 	genInformer "github.com/fission/fission/pkg/generated/informers/externalversions"
- func GetInformersForNamespaces(client versioned.Interface, defaultSync time.Duration, kind string) map[string]cache.SharedIndexInformer {
- 	informers := make(map[string]cache.SharedIndexInformer)
- 	for _, ns := range DefaultNSResolver().FissionResourceNS {
- 		factory := genInformer.NewSharedInformerFactoryWithOptions(client, defaultSync, genInformer.WithNamespace(ns)).Core().V1()
- 		switch kind {
- 		case fv1.CanaryConfigResource:
- 			informers[ns] = factory.CanaryConfigs().Informer()
- 		case fv1.EnvironmentResource:
- 			informers[ns] = factory.Environments().Informer()
- 		case fv1.FunctionResource:
- 			informers[ns] = factory.Functions().Informer()
- 		case fv1.HttpTriggerResource:
- 			informers[ns] = factory.HTTPTriggers().Informer()
--- pkg/utils/utils.go
- func IsNetworkError(err error) bool {
- 	_, ok := err.(net.Error)
- 	return ok
- }
- func SanitizeFilePath(path string, safedir string) (string, error) {
- 	if len(path) == 0 {
- 		return "", errors.New("invalid path")
- 	}
- 	if len(safedir) == 0 {
- 		return "", errors.New("invalid safe directory")
- 	}
- 	normalizedPath := filepath.Clean(path)
- 	if normalizedPath != path {
- 		return "", errors.New("invalid path")
- 	}
```
Removed test lines:
```
pkg/utils/backoff_test.go: require.NoError(t, err)
pkg/utils/backoff_test.go: assert.Equal(t, time.Second, b.GetInitialInterval())
pkg/utils/backoff_test.go: assert.Equal(t, 10*time.Second, b.GetMaxInterval())
pkg/utils/backoff_test.go: assert.Equal(t, 2.0, b.GetMultiplier())
pkg/utils/backoff_test.go: assert.Equal(t, float64(5), b.GetMaxCount())
pkg/utils/backoff_test.go: assert.Equal(t, time.Second, b.GetCurrentBackoffDuration())
pkg/utils/backoff_test.go: require.Error(t, err, "negative values must be rejected")
pkg/utils/backoff_test.go: assert.Equal(t, DefaultInitialInterval, b.GetInitialInterval())
pkg/utils/backoff_test.go: assert.Equal(t, DefaultMaxInterval, b.GetMaxInterval())
pkg/utils/backoff_test.go: assert.Equal(t, DefaultMultiplier, b.GetMultiplier())
pkg/utils/backoff_test.go: assert.Equal(t, float64(DefaultMaxCount), b.GetMaxCount())
pkg/utils/backoff_test.go: assert.Equal(t, DefaultInitialInterval, b.GetCurrentBackoffDuration())
```
Added test lines:
```
(none)
```
Label: N — unrelated backoff tests removed or moved

## 6. GHSA-6r69-c6wg-7g8m | Go github.com/jhaals/yopass | CWE-400 (resource / DoS / memory)

https://github.com/jhaals/yopass/commit/61e31ead04a4fc27ce80bed226af41c7c0426ccf

yopass Prometheus metrics middleware allows remote memory exhaustion through unbounded method labels

What the fix changed in the source:
```
--- pkg/server/server.go
- 		http.MethodPatch, http.MethodDelete, http.MethodOptions:
+ 		http.MethodPatch, http.MethodDelete, http.MethodConnect,
+ 		http.MethodOptions, http.MethodTrace:
```
Removed test lines:
```
pkg/server/server_test.go: if err != nil {
pkg/server/server_test.go: t.Fatal(err)
pkg/server/server_test.go: if n != 1 {
pkg/server/server_test.go: t.Fatalf(`Expected all unknown methods collapsed into 1 series; got %d`, n)
```
Added test lines:
```
pkg/server/server_test.go: for _, name := range []string{"yopass_http_requests_total", "yopass_http_request_duration_seconds"} {
pkg/server/server_test.go: if err != nil {
pkg/server/server_test.go: t.Fatal(err)
pkg/server/server_test.go: if n != 1 {
pkg/server/server_test.go: t.Fatalf(`Expected all unknown methods collapsed into 1 %s series; got %d`, name, n)
```
Label: N — only the assertion message changed

## 7. GHSA-gx76-c99x-2c96 | PyPI aiohttp | CWE-565 (authn / authz / session)

https://github.com/aio-libs/aiohttp/commit/6a07c171ef9f3be583e2907dcd1931372efca8d6

AIOHTTP: Cookie from subdomain can remove Host-Only Scope from existing cookies

What the fix changed in the source:
```
--- aiohttp/abc.py
-     def host_only_cookies(self) -> frozenset[tuple[str, str]]:
+     def host_only_cookies(self) -> frozenset[tuple[str, str, str]]:
--- aiohttp/cookiejar.py
-         self._host_only_cookies: set[tuple[str, str]] = set()
-     def host_only_cookies(self) -> frozenset[tuple[str, str]]:
-                 if (domain, name) in self._host_only_cookies:
-             self._host_only_cookies.discard((domain, name))
-             if not domain and hostname is not None:
-                 self._host_only_cookies.add((hostname, name))
-                 domain = cookie["domain"] = hostname
-             if hostname and not self._is_domain_match(domain, hostname):
-                 if (domain, name) in self._host_only_cookies and domain != hostname:
-     def host_only_cookies(self) -> frozenset[tuple[str, str]]:
+         self._host_only_cookies: set[tuple[str, str, str]] = set()
+     def host_only_cookies(self) -> frozenset[tuple[str, str, str]]:
+                 if (domain, path, name) in self._host_only_cookies:
+             self._host_only_cookies.discard((domain, path, name))
+             if domain and hostname and not self._is_domain_match(domain, hostname):
+             if not domain and hostname is not None:
+                 self._host_only_cookies.add((hostname, path, name))
+                 domain = cookie["domain"] = hostname
+             else:
+                 self._host_only_cookies.discard((domain, path, name))
+                 if domain != hostname and p + (name,) in self._host_only_cookies:
+     def host_only_cookies(self) -> frozenset[tuple[str, str, str]]:
```
Removed test lines:
```
tests/test_cookiejar.py: assert ("example.com", "hostonly") in host_only
tests/test_cookiejar.py: assert jar_load.host_only_cookies == frozenset({("auth.example.com", "sid")})
```
Added test lines:
```
tests/test_cookiejar.py: assert ("example.com", "", "hostonly") in host_only
tests/test_cookiejar.py: assert "sid" not in jar.filter_cookies(subdomain)
tests/test_cookiejar.py: assert ("auth.example.com", "", "sid") in jar.host_only_cookies
tests/test_cookiejar.py: assert "sid" not in jar.filter_cookies(subdomain)
tests/test_cookiejar.py: assert jar.filter_cookies(origin)["sid"].value == "secret"
tests/test_cookiejar.py: assert ("example.com", "", "sid") in jar.host_only_cookies
tests/test_cookiejar.py: assert "sid" not in jar.filter_cookies(subdomain)
tests/test_cookiejar.py: assert jar.host_only_cookies == frozenset()
tests/test_cookiejar.py: assert jar.filter_cookies(subdomain)["sid"].value == "domainwide"
tests/test_cookiejar.py: assert jar_load.host_only_cookies == frozenset({("auth.example.com", "", "sid")})
tests/test_cookiejar.py: assert jar_load.host_only_cookies == frozenset({("example.com", "", "sid")})
tests/test_cookiejar.py: assert "sid" not in jar_load.filter_cookies(subdomain)
```
Label: N — the data structure gained a path field; same semantics

## 8. GHSA-ffqj-6fqr-9h24 | PyPI pyjwt | CWE-327 (crypto / protocol / config)

https://github.com/jpadilla/pyjwt/commit/9c528670c455b8d948aff95ed50e22940d1ad3fc

Key confusion through non-blocklisted public key formats

What the fix changed in the source:
```
--- jwt/__init__.py
- __version__ = "2.3.0"
+ __version__ = "2.4.0"
--- jwt/algorithms.py
-         invalid_strings = [
-             b"-----BEGIN PUBLIC KEY-----",
-             b"-----BEGIN CERTIFICATE-----",
-             b"-----BEGIN RSA PUBLIC KEY-----",
-             b"ssh-rsa",
-         ]
-         if any(string_value in key for string_value in invalid_strings):
-             if isinstance(
-                 key,
-                 (Ed25519PrivateKey, Ed25519PublicKey, Ed448PrivateKey, Ed448PublicKey),
-             ):
-                 return key
-                     return load_pem_public_key(key)
-                 if "-----BEGIN PRIVATE" in str_key:
-                     return load_pem_private_key(key, password=None)
+     is_pem_format,
+     is_ssh_key,
+         if is_pem_format(key) or is_ssh_key(key):
+                     key = load_pem_public_key(key)
+                 elif "-----BEGIN PRIVATE" in str_key:
+                     key = load_pem_private_key(key, password=None)
+                 elif str_key[0:4] == "ssh-":
+                     key = load_ssh_public_key(key)
+             if not isinstance(
+                 key,
+                 (Ed25519PrivateKey, Ed25519PublicKey, Ed448PrivateKey, Ed448PublicKey),
+             ):
+                 raise InvalidKeyError(
+                     "Expecting a EllipticCurvePrivateKey/EllipticCurvePublicKey. Wrong key provided for EdDSA algorithms"
+                 )
+             return key
--- jwt/utils.py
+ import re
+ _PEMS = {
+     b"CERTIFICATE",
+     b"TRUSTED CERTIFICATE",
+     b"PRIVATE KEY",
+     b"PUBLIC KEY",
+     b"ENCRYPTED PRIVATE KEY",
+     b"OPENSSH PRIVATE KEY",
+     b"DSA PRIVATE KEY",
+     b"RSA PRIVATE KEY",
+     b"RSA PUBLIC KEY",
+     b"EC PRIVATE KEY",
+     b"DH PARAMETERS",
+     b"NEW CERTIFICATE REQUEST",
+     b"CERTIFICATE REQUEST",
+     b"SSH2 PUBLIC KEY",
+     b"SSH2 ENCRYPTED PRIVATE KEY",
+     b"X509 CRL",
+ }
+ _PEM_RE = re.compile(
+     b"----[- ]BEGIN ("
+     + b"|".join(_PEMS)
+     + b""")[- ]----\r?
+ .+?\r?
```
Removed test lines:
```
tests/test_algorithms.py: with pytest.raises(TypeError):
```
Added test lines:
```
tests/test_advisory.py: with pytest.raises(InvalidKeyError):
tests/test_advisory.py: with pytest.raises(InvalidKeyError):
tests/test_algorithms.py: with pytest.raises(InvalidKeyError):
```
Label: N — exception type changed (TypeError to InvalidKeyError); the input was rejected before and after

## 9. GHSA-4x9p-g9wm-8q7f | PyPI pydantic-ai | CWE-212, CWE-532 (information exposure)

https://github.com/pydantic/pydantic-ai/commit/4e013c51a50659aba2adf7853bfb22bb77f6a518

Pydantic AI OpenTelemetry instrumentation: exception events on tool and agent run spans include content when `include_content=False`

What the fix changed in the source:
```
--- pydantic_ai_slim/pydantic_ai/_instrumentation.py
- from opentelemetry.trace import INVALID_SPAN, SpanKind, get_current_span
-         with settings.tracer.start_as_current_span(span_name, attributes=attributes, kind=SpanKind.CLIENT) as span:
+ from opentelemetry.trace import INVALID_SPAN, Span, SpanKind, Status, StatusCode, get_current_span
+ def record_exception(span: Span, error: BaseException, *, include_content: bool, escaped: bool = True) -> None:
+     With content capture enabled this is the OTel SDK's own `Span.record_exception`. Without it,
+     only the exception type is kept: the message and stack trace of an exception raised around
+     a tool, a model request or an agent run can quote content the setting is meant to withhold --
+     a tool retry or failure carries the text the model sees, an exception chained from one repeats
+     that text in its stack trace, a provider's error response can echo the request, and validation
+     errors and user exceptions may echo the rejected arguments. The type and `escaped` formatting
+     match what `Span.record_exception` would have produced.
+     if not span.is_recording():
+         return
+     if include_content:
+         span.record_exception(error, escaped=escaped)
+         return
+     error_type = type(error)
+     type_name = (
+         f'{error_type.__module__}.{error_type.__qualname__}'
+         if error_type.__module__ != 'builtins'
+         else error_type.__qualname__
+     )
+     span.add_event('exception', attributes={'exception.type': type_name, 'exception.escaped': str(escaped)})
+ def set_error_status(span: Span, error: BaseException, *, include_content: bool) -> None:
+     The SDK's description is `f'{type(exc).__name__}: {exc}'`, which repeats the message the
+     exception event carries, so it is withheld alongside it when content capture is off.
+     if not span.is_recording():
--- pydantic_ai_slim/pydantic_ai/capabilities/instrumentation.py
- from opentelemetry.trace import Span, Status, StatusCode
- def _record_exception(span: Span, error: BaseException, *, include_content: bool, escaped: bool = True) -> None:
-     With content capture enabled this is the OTel SDK's own `Span.record_exception`. Without it,
-     only the exception type is kept: the message and stack trace of an exception raised around
-     a tool or an agent run can quote content the setting is meant to withhold -- a tool retry
-     or failure carries the text the model sees, an exception chained from one repeats that text
-     in its stack trace, and validation errors and user exceptions may echo the rejected
-     arguments. The type and `escaped` formatting match what `Span.record_exception` would have
-     produced.
-     if include_content:
-         span.record_exception(error, escaped=escaped)
-         return
-     error_type = type(error)
-     type_name = (
-         f'{error_type.__module__}.{error_type.__qualname__}'
+ from opentelemetry.trace import StatusCode
+     record_exception as _record_exception,
+     record_uncaught_errors as _record_uncaught_errors,
+         with (
+             settings.tracer.start_as_current_span(
+                 names.get_agent_run_span_name(agent_name),
+                 attributes=span_attributes,
+                 record_exception=False,
+                 set_status_on_exception=False,
+             ) as span,
+             _record_uncaught_errors(span, include_content=settings.include_content),
+         ):
+                 result = await handler()
--- pydantic_ai_slim/pydantic_ai/realtime/_instrumentation.py
-     @staticmethod
-     def record_error(span: Span, error: BaseException) -> None:
```
Removed test lines:
```
tests/test_logfire.py: assert descriptions == ([] if failure == 'failed' else [IsStr(regex=r'\w+: [\s\S]+')])
tests/test_logfire.py: assert descriptions == []
```
Added test lines:
```
tests/realtime/test_instrumentation.py: with pytest.raises(ModelHTTPError):
tests/realtime/test_instrumentation.py: if event.name == 'exception'
tests/realtime/test_instrumentation.py: assert [(name, attributes['exception.type']) for name, attributes in events] == [
tests/realtime/test_instrumentation.py: assert all(span.status.description is None for span in spans.values())
tests/realtime/test_instrumentation.py: assert all({'exception.message', 'exception.stacktrace'} <= set(a) for _, a in events)
tests/realtime/test_instrumentation.py: assert 'prompt-secret' in str(events)
tests/realtime/test_instrumentation.py: assert all(set(a) == {'exception.type', 'exception.escaped'} for _, a in events)
tests/realtime/test_instrumentation.py: assert 'prompt-secret' not in str(events)
tests/test_logfire.py: assert [span.name for span in errored] == [name for name, _, _ in _EXPECTED_EXCEPTION_EVENTS[failure]]
tests/test_logfire.py: assert [span.status.description for span in errored] == [
tests/test_logfire.py: if include_content and failure == 'exception':
tests/test_logfire.py: assert errored[-1].status.description == 'ValueError: exception-secret'
```
Label: Y — old test expected exception content in span descriptions, which is the leak that include_content=False should prevent

## 10. GHSA-5wpj-c6f7-24x8 | PyPI tensorflow | CWE-20, CWE-475 (input validation / injection)

https://github.com/tensorflow/tensorflow/commit/dbdd98c37bc25249e8f288bd30d01e118a7b4498

Undefined behavior when users supply invalid resource handles

What the fix changed in the source:
```
--- tensorflow/python/ops/summary_ops_v2.py
+   del name  # unused
+   raise ValueError("Invalid argument to flush(): %r" % (writer,))
+ def legacy_raw_flush(writer=None, name=None):
+   Do not use this function in any new code. Not supported and not part of the
+   public TF APIs.
+   Args:
+     writer: The `tf.summary.SummaryWriter` to flush. If None, the current
+       default writer will be used instead; if there is no current writer, this
+       returns `tf.no_op`. For this legacy version only, also accepts a raw
+       resource tensor pointing to the underlying C++ writer resource.
+     name: Ignored legacy argument for a name for the operation.
+   Returns:
+     The created `tf.Operation`.
+   if writer is None or isinstance(writer, SummaryWriter):
+     return flush(writer, name)
```
Removed test lines:
```
tensorflow/python/kernel_tests/summary_ops/summary_ops_test.py: self.assertEqual(4, get_total())
tensorflow/python/kernel_tests/summary_ops/summary_ops_test.py: self.assertEqual(5, get_total())
```
Added test lines:
```
tensorflow/python/kernel_tests/summary_ops/summary_ops_test.py: with self.assertRaisesRegex(ValueError, 'Invalid argument to flush'):
```
Label: Y — flush() now rejects raw resource handles; old test asserted flushing with a raw handle succeeds   [revised with source diff]

## 11. GHSA-7wx4-6vff-v64p | PyPI diffusers | CWE-367 (other / unspecified)

https://github.com/huggingface/diffusers/commit/a37f6f8394ac2a7ee8360c3abea811efe54512b1

Diffusers: TOCTOU Trust Remote Code Bypass

What the fix changed in the source:
```
--- src/diffusers/models/auto_model.py
+                 trust_remote_code=trust_remote_code,
+                 trust_remote_code=trust_remote_code,
+                 trust_remote_code=trust_remote_code,
--- src/diffusers/modular_pipelines/modular_pipeline.py
+             trust_remote_code=trust_remote_code,
--- src/diffusers/pipelines/pipeline_loading_utils.py
-     library_name, class_name, importable_classes, pipelines, is_pipeline_module, component_name=None, cache_dir=None
-             component_folder, module_file=library_name + ".py", class_name=class_name
+     library_name,
+     class_name,
+     importable_classes,
+     pipelines,
+     is_pipeline_module,
+     component_name=None,
+     cache_dir=None,
+     trust_remote_code: bool = False,
+             component_folder,
+             module_file=library_name + ".py",
+             class_name=class_name,
+             trust_remote_code=trust_remote_code,
+     trust_remote_code: bool = False,
+         trust_remote_code=trust_remote_code,
+     trust_remote_code: bool = False,
+             trust_remote_code=trust_remote_code,
+     trust_remote_code: bool = False,
+         trust_remote_code=trust_remote_code,
--- src/diffusers/pipelines/pipeline_utils.py
-             load_components_from_hub = len(custom_components) > 0
-             if load_pipe_from_hub and not trust_remote_code:
-                 raise ValueError(
-                     f"The repository for {pretrained_model_name} contains custom code in {custom_pipeline}.py which must be executed to correctly "
-                     f"load the model. You can inspect the repository content at https://hf.co/{pretrained_model_name}/blob/main/{custom_pipeline}.py.\n"
-                     f"Please pass the argument `trust_remote_code=True` to allow custom code to be run."
-                 )
-             if load_components_from_hub and not trust_remote_code:
-                 raise ValueError(
-                     f"The repository for {pretrained_model_name} contains custom code in {'.py, '.join([os.path.join(k, v) for k, v in custom_components.items()])} which must be executed to correctl
-                     f"load the model. You can inspect the repository content at {', '.join([f'https://hf.co/{pretrained_model_name}/{k}/{v}.py' for k, v in custom_components.items()])}.\n"
-                     f"Please pass the argument `trust_remote_code=True` to allow custom code to be run."
-                 )
-             pipeline_class = _get_custom_pipeline_class(custom_pipeline, revision=custom_revision)
+         trust_remote_code = kwargs.pop("trust_remote_code", False)
+                 trust_remote_code=trust_remote_code,
+             trust_remote_code=trust_remote_code,
+                     trust_remote_code=trust_remote_code,
+                 trust_remote_code=trust_remote_code,
+         trust_remote_code = kwargs.pop("trust_remote_code", False)
+             pipeline_class = _get_custom_pipeline_class(
+                 custom_pipeline, revision=custom_revision, trust_remote_code=trust_remote_code
+             )
--- src/diffusers/utils/dynamic_modules_utils.py
-     if os.path.isfile(module_file_or_url):
-     elif pretrained_model_name_or_path.count("/") == 0:
+     trust_remote_code: bool = False,
+         trust_remote_code (`bool`, *optional*, defaults to `False`):
+             Whether or not to allow for custom pipelines and components defined on the Hub in their own files. This
+             option should only be set to `True` for repositories you trust and in which you have read the code, as it
+             will execute code present on the Hub on your local machine.
+     if DIFFUSERS_DISABLE_REMOTE_CODE:
```
Removed test lines:
```
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError):
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError):
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError):
```
Added test lines:
```
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError) as cm:
tests/pipelines/test_pipelines.py: self.assertIn(
tests/pipelines/test_pipelines.py: self.assertRaises(ValueError) as cm,
tests/pipelines/test_pipelines.py: self.assertIn(
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError) as cm:
tests/pipelines/test_pipelines.py: self.assertIn(
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError) as cm:
tests/pipelines/test_pipelines.py: self.assertIn(
tests/pipelines/test_pipelines.py: with self.assertRaises(ValueError) as cm:
tests/pipelines/test_pipelines.py: self.assertIn(
tests/pipelines/test_pipelines.py: assert pipeline.config.unet == ("diffusers_modules.local.my_unet_model", "MyUNetModel")
tests/pipelines/test_pipelines.py: assert pipeline.config.scheduler == ("diffusers_modules.local.my_scheduler", "MyScheduler")
```
Label: N — assertRaises kept; message check added

## 12. GHSA-g8xg-jgj6-49r3 | PyPI django | CWE-400 (resource / DoS / memory)

https://github.com/django/django/commit/0cc350a896f70ace18280410eb616a9197d862b0

Django is vulnerable to Denial of Service attack in formset 

What the fix changed in the source:
```
--- django/forms/formsets.py
-         for i in xrange(self.total_form_count()):
-              'max_num': max_num}
+ DEFAULT_MAX_NUM = 1000
+         for i in xrange(min(self.total_form_count(), self.absolute_max)):
+     if max_num is None:
+         max_num = DEFAULT_MAX_NUM
+     absolute_max = max(DEFAULT_MAX_NUM, max_num)
+              'max_num': max_num, 'absolute_max': absolute_max}
```
Removed test lines:
```
tests/regressiontests/forms/tests/formsets.py: self.assertHTMLEqual(str(formset), """<input type="hidden" name="choices-TOTAL_FORMS" value="1" /><input type="hidden" name="choices-INITIAL_FORMS" value="0" /><input type="
tests/regressiontests/generic_inline_admin/tests.py: self.assertEqual(formset.max_num, None)
```
Added test lines:
```
tests/regressiontests/forms/tests/formsets.py: self.assertHTMLEqual(str(formset), """<input type="hidden" name="choices-TOTAL_FORMS" value="1" /><input type="hidden" name="choices-INITIAL_FORMS" value="0" /><input type="
tests/regressiontests/forms/tests/formsets.py: self.assertEqual(len(formset.forms), 3)
tests/regressiontests/forms/tests/formsets.py: self.assertEqual(len(formset.forms), 4)
tests/regressiontests/generic_inline_admin/tests.py: self.assertEqual(formset.max_num, DEFAULT_MAX_NUM)
```
Label: Y — old test asserted formset.max_num == None (unbounded), the DoS-enabling default

## 13. GHSA-qmjj-p7m9-wjrv | npm @actual-app/sync-server | CWE-862 (authn / authz / session)

https://github.com/actualbudget/actual/commit/9966c024cb75f57943193cac8e42f401efed9d08

@actual-app/sync-server: Missing authorization in sync endpoints allows cross-user budget file access in multi-user mode

What the fix changed in the source:
```
--- packages/sync-server/migrations/1763873600000-backfill-files-owner.js
+ import { getAccountDb } from '../src/account-db';
+ export const up = async function () {
+   const accountDb = getAccountDb();
+   const admin = accountDb.first(
+     'SELECT id FROM users WHERE role = ? ORDER BY id LIMIT 1',
+     ['ADMIN'],
+   );
+   if (admin) {
+     accountDb.mutate('UPDATE files SET owner = ? WHERE owner IS NULL', [
+       admin.id,
+     ]);
+   }
+ };
+ export const down = async function () {
+ };
--- packages/sync-server/src/app-sync.ts
-   if (!verifyFileExists(fileId, filesService, res, 'file not found')) {
-   if (!verifyFileExists(fileId, filesService, res, 'User or file not found')) {
-   if (!verifyFileExists(fileId, filesService, res, 'file not found')) {
-   const { user_id: userId } = res.locals;
-   const isOwner = file.owner === userId;
-   const isServerAdmin = isAdmin(userId);
-   if (!isOwner && !isServerAdmin) {
-     res.status(403).send({
-       status: 'error',
-       reason: 'forbidden',
-       details: 'file-delete-not-allowed',
-     });
+ import * as UserService from './services/user-service';
+ function requireFileAccess(file: File, userId: string) {
+   const isOwner = file.owner === userId;
+   const isServerAdmin = isAdmin(userId);
+   if (isOwner || isServerAdmin) {
+     return null;
+   }
+   if (UserService.countUserAccess(file.id, userId) > 0) {
+     return null;
+   }
+   return 'file-access-not-allowed';
+ }
+   const fileAccessError = requireFileAccess(currentFile, res.locals.user_id);
+   if (fileAccessError) {
+     res.status(403);
+     res.send(fileAccessError);
+     return;
+   }
+   const fileAccessError = requireFileAccess(file, res.locals.user_id);
+   if (fileAccessError) {
+     res.status(403);
+     res.send(fileAccessError);
+     return;
+   }
+   const file = verifyFileExists(fileId, filesService, res, 'file-not-found');
```
Removed test lines:
```
packages/sync-server/src/app-sync.test.ts: expect(res.text).toBe('file not found');
packages/sync-server/src/app-sync.test.ts: expect(res.text).toBe('file not found');
packages/sync-server/src/app-sync.test.ts: expect(res.body).toEqual({
```
Added test lines:
```
packages/sync-server/src/app-sync.test.ts: const fileId = crypto.randomBytes(16).toString('hex');
packages/sync-server/src/app-sync.test.ts: expect(res.statusCode).toEqual(403);
packages/sync-server/src/app-sync.test.ts: expect(res.text).toEqual('file-access-not-allowed');
packages/sync-server/src/app-sync.test.ts: const fileId = crypto.randomBytes(16).toString('hex');
packages/sync-server/src/app-sync.test.ts: expect(res.statusCode).toEqual(200);
packages/sync-server/src/app-sync.test.ts: expect(res.body).toEqual({
packages/sync-server/src/app-sync.test.ts: expect(res.text).toBe('file-not-found');
packages/sync-server/src/app-sync.test.ts: const fileId = crypto.randomBytes(16).toString('hex');
packages/sync-server/src/app-sync.test.ts: expect(res.statusCode).toEqual(403);
packages/sync-server/src/app-sync.test.ts: expect(res.text).toEqual('file-access-not-allowed');
packages/sync-server/src/app-sync.test.ts: const fileId = crypto.randomBytes(16).toString('hex');
packages/sync-server/src/app-sync.test.ts: expect(res.statusCode).toEqual(200);
```
Label: N — error string renamed; authorization tests were added

## 14. GHSA-xwcq-pm8m-c4vf | npm crypto-js | CWE-327, CWE-328, CWE-916 (crypto / protocol / config)

https://github.com/brix/crypto-js/commit/421dd538b2d34e7c24a5b72cc64dc2b9167db40a

crypto-js PBKDF2 1,000 times weaker than specified in 1993 and 1.3M times weaker than current standard

What the fix changed in the source:
```
--- grunt/config/modularize.js
-                 "components": ["core", "sha1", "hmac", "pbkdf2"]
+                 "components": ["core", "sha256", "hmac", "pbkdf2"]
--- src/pbkdf2.js
-     var SHA1 = C_algo.SHA1;
-             hasher: SHA1,
-             iterations: 1
+     var SHA256 = C_algo.SHA256;
+             hasher: SHA256,
+             iterations: 250000
```
Removed test lines:
```
test/pbkdf2-test.js: Y.Assert.areEqual('cdedb5281bb2f801565a1122b2563515', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('01dbee7f4a9e243e988b62c73cda935d', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32, iterations: 2 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32, iterations: 2 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('5c08eb61fdf71e4e4ec3cf6ba1f5512b', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32, iterations: 1200 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32, iterations: 1200 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('d1daa78615f287e6a1c8b120d7062a49', C.PBKDF2('password', C.enc.Hex.parse('1234567878563412'), { keySize: 128/32, iterations: 5 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('d1daa78615f287e6a1c8b120d7062a493f98d203e6be49a6adf4fa574b6e64ee', C.PBKDF2('password', C.enc.Hex.parse('1234567878563412'), { keySize: 256/32, iterations: 5 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('139c30c0966bc32ba55fdbf212530ac9', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase equals block size', { keySize: 128/32, iterations: 1200
test/pbkdf2-test.js: Y.Assert.areEqual('139c30c0966bc32ba55fdbf212530ac9c5ec59f1a452f5cc9ad940fea0598ed1', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase equals block size', { k
test/pbkdf2-test.js: Y.Assert.areEqual('9ccad6d468770cd51b10e6a68721be61', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase exceeds block size', { keySize: 128/32, iterations: 12
test/pbkdf2-test.js: Y.Assert.areEqual('9ccad6d468770cd51b10e6a68721be611a8b4d282601db3b36be9246915ec82a', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase exceeds block size', {
```
Added test lines:
```
test/pbkdf2-test.js: Y.Assert.areEqual('62929ab995a1111c75c37bc562261ea3', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('62929ab995a1111c75c37bc562261ea3fb3cdc7e725c4ca87c03cec5bb7663e1', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('262fb72ea65b44ab5ceba7f8c8bfa781', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32, iterations: 2 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('262fb72ea65b44ab5ceba7f8c8bfa7815ff9939204eb7357a59a75877d745777', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32, iterations: 2 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('c76a982415f1acc71dc197273c5b6ada', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 128/32, iterations: 1200 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('c76a982415f1acc71dc197273c5b6ada32f62915ed461718aad32843762433fa', C.PBKDF2('password', 'ATHENA.MIT.EDUraeburn', { keySize: 256/32, iterations: 1200 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('74e98b2e9eeddaab3113c1efc6d82b07', C.PBKDF2('password', C.enc.Hex.parse('1234567878563412'), { keySize: 128/32, iterations: 5 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('74e98b2e9eeddaab3113c1efc6d82b073c4860195b3e0737fa21a4778f376321', C.PBKDF2('password', C.enc.Hex.parse('1234567878563412'), { keySize: 256/32, iterations: 5 }).toString());
test/pbkdf2-test.js: Y.Assert.areEqual('c1dfb29a4d2f2fb67c6f78d074d66367', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase equals block size', { keySize: 128/32, iterations: 1200
test/pbkdf2-test.js: Y.Assert.areEqual('c1dfb29a4d2f2fb67c6f78d074d663671e6fd4da1e598572b1fecf256cb7cf61', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase equals block size', { k
test/pbkdf2-test.js: Y.Assert.areEqual('22344bc4b6e32675a8090f3ea80be01d', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase exceeds block size', { keySize: 128/32, iterations: 12
test/pbkdf2-test.js: Y.Assert.areEqual('22344bc4b6e32675a8090f3ea80be01d5f95126a2cddc3facc4a5e6dca04ec58', C.PBKDF2('XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX', 'pass phrase exceeds block size', {
```
Label: Y — old test vectors pinned the outputs of the weak PBKDF2 defaults; the fix changes every expected hash

## 15. GHSA-mv4h-qm24-x4gh | npm jcbrand/converse.js | CWE-200 (information exposure)

https://github.com/conversejs/converse.js/commit/ba09996998df38a5eb76903457fbb1077caabe25

Converse.js Exposure of Sensitive Information

What the fix changed in the source:
```
--- src/converse-bookmarks.js
-                 renderHeading () {
-                             const div = document.createElement('div');
-                             div.innerHTML = this.generateHeadingHTML();
-                             const bookmark_button = tpl_chatroom_bookmark_toggle(
-                                 _.assignIn(
-                                     this.model.toJSON(),
-                                     {
-                                         info_toggle_bookmark: __('Bookmark this room'),
-                                         bookmarked: this.model.get('bookmarked')
-                                     }
-                                 ));
-                             const close_button = div.querySelector('.close-chatbox-button');
-                             close_button.insertAdjacentHTML('afterend', bookmark_button);
-                             this.el.querySelector('.chat-head-chatroom').innerHTML = div.innerHTML;
-                         });
+                 renderBookmarkToggle () {
+                     const bookmark_button = tpl_chatroom_bookmark_toggle(
+                         _.assignIn(this.model.toJSON(), {
+                             info_toggle_bookmark: __('Bookmark this room'),
+                             bookmarked: this.model.get('bookmarked')
+                         }));
+                     const close_button = this.el.querySelector('.close-chatbox-button');
+                     close_button.insertAdjacentHTML('afterend', bookmark_button);
+                 },
+                 renderHeading () {
+                     this.__super__.renderHeading.apply(this, arguments);
+                     const { _converse } = this.__super__;
+                             this.renderBookmarkToggle();
+                         }).catch(_.partial(_converse.log, _, Strophe.LogLevel.FATAL));
+                 Promise.all([
+                     _converse.api.disco.getIdentity('pubsub', 'pep', _converse.bare_jid),
+                     _converse.api.disco.supports(Strophe.NS.PUBSUB+'#publish-options', _converse.bare_jid)
+                 ]).then((args) => {
+                     const identity = args[0],
+                           options_support = args[1];
+                     if (_.isNil(identity) || !options_support.supported) {
```
Removed test lines:
```
spec/bookmarks.js: expect(view.renderBookmarkForm).toHaveBeenCalled();
spec/bookmarks.js: expect(view.closeForm).toHaveBeenCalled();
spec/bookmarks.js: expect($bookmark.hasClass('on-button'), false);
spec/bookmarks.js: expect(view.renderBookmarkForm).toHaveBeenCalled();
spec/bookmarks.js: expect(view.model.get('bookmarked')).toBeFalsy();
spec/bookmarks.js: expect(view.model.get('bookmarked')).toBeTruthy();
spec/bookmarks.js: expect($bookmark.hasClass('on-button'), true);
spec/bookmarks.js: expect(sent_stanza.toLocaleString()).toBe(
spec/bookmarks.js: expect(_.isUndefined(_converse.chatboxviews.get(jid))).toBeTruthy();
spec/bookmarks.js: expect(_.isUndefined(_converse.chatboxviews.get(jid))).toBeFalsy();
spec/bookmarks.js: expect(_.includes(bookmark_icon.classList, 'button-on')).toBeFalsy();
spec/bookmarks.js: expect(_.includes(bookmark_icon.classList, 'button-on')).toBeTruthy();
```
Added test lines:
```
spec/bookmarks.js: expect(view.renderBookmarkForm).toHaveBeenCalled();
spec/bookmarks.js: expect(view.closeForm).toHaveBeenCalled();
spec/bookmarks.js: expect($bookmark.hasClass('on-button'), false);
spec/bookmarks.js: expect(view.renderBookmarkForm).toHaveBeenCalled();
spec/bookmarks.js: expect(view.model.get('bookmarked')).toBeFalsy();
spec/bookmarks.js: expect($bookmark.hasClass('on-button'), true);
spec/bookmarks.js: expect(_.isUndefined(_converse.chatboxviews.get(jid))).toBeTruthy();
spec/bookmarks.js: expect(_.isUndefined(_converse.chatboxviews.get(jid))).toBeFalsy();
spec/bookmarks.js: expect(_.includes(bookmark_icon.classList, 'button-on')).toBeFalsy();
spec/bookmarks.js: expect(_.includes(bookmark_icon.classList, 'button-on')).toBeTruthy();
spec/bookmarks.js: expect(_.includes(bookmark_icon.classList, 'button-on')).toBeFalsy();
spec/bookmarks.js: expect(_converse.bookmarks.length).toBe(1);
```
Label: N — bookmark tests restructured

## 16. GHSA-6jqm-3c9g-pch7 | npm @cubejs-backend/api-gateway | CWE-89 (input validation / injection)

https://github.com/cube-js/cube.js/commit/3c614674fed6ca17df08bbba8c835ef110167570

@cubejs-backend/api-gateway row level security bypass

What the fix changed in the source:
```
--- packages/cubejs-api-gateway/src/gateway.ts
-       const { metaConfig, cubeDefinitions, dataSources } = metaConfigExtended;
-       res({ cubes, dataSources });
+       const { metaConfig, cubeDefinitions } = metaConfigExtended;
+       res({ cubes });
--- packages/cubejs-server-core/src/core/CompilerApi.js
-   async getDataSources(cubeEvaluator) {
-     return Promise.all(cubeEvaluator.cubeNames().map(async cube => cubeEvaluator.cubeFromPath(cube).dataSource ?? 'default'));
-   }
-     const { metaTransformer, cubeEvaluator } = await this.getCompilers(options);
-       dataSources: await this.getDataSources(cubeEvaluator),
+     const { metaTransformer } = await this.getCompilers(options);
```
Removed test lines:
```
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended).toHaveProperty('dataSources');
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended.dataSources).toEqual(['default']);
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtendedSpy).toHaveBeenCalled();
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended).toHaveProperty('metaConfig');
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended.metaConfig.length).toBeGreaterThan(0);
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended).toHaveProperty('cubeDefinitions');
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended).toHaveProperty('dataSources');
packages/cubejs-server-core/test/unit/index.test.ts: expect(metaConfigExtended.dataSources).toEqual(['dataSource']);
```
Added test lines:
```
(none)
```
Label: Y — fix removes dataSources from the meta response; old test asserted dataSources is exposed   [revised with source diff]

## 17. GHSA-jx2c-rxcm-jvmq | npm fastify | CWE-436 (other / unspecified)

https://github.com/fastify/fastify/commit/32d7b6add39ddf082d92579a58bea7018c5ac821

Fastify's Content-Type header tab character allows body validation bypass

What the fix changed in the source:
```
--- lib/content-type-parser.js
-       this.parserList.unshift(contentType)
-       this.customParsers.set(contentType, parser)
-     contentType = contentType.trim().toLowerCase()
-   if (contentType === 'application/json' && this.customParsers.has(contentType)) {
-     return this.customParsers.get(contentType).fn !== this[kDefaultJsonParse]
-   }
-   if (contentType === 'text/plain' && this.customParsers.has(contentType)) {
-     return this.customParsers.get(contentType).fn !== defaultPlainTextParser
-   let parser = this.customParsers.get(contentType)
-   if (parser !== undefined) return parser
-   parser = this.cache.get(contentType)
-   const caseInsensitiveContentType = contentType.toLowerCase()
-   for (let i = 0; i !== this.parserList.length; ++i) {
-     const parserListItem = this.parserList[i]
-     if (
+ const ContentType = require('./content-type')
+       const ct = new ContentType(contentType)
+       if (ct.isValid === false) {
+         throw new FST_ERR_CTP_INVALID_TYPE()
+       }
+       const normalizedContentType = ct.toString()
+       this.parserList.unshift(normalizedContentType)
+       this.customParsers.set(normalizedContentType, parser)
+     contentType = new ContentType(contentType).toString()
+   if (typeof contentType === 'string') {
+     const ct = new ContentType(contentType).toString()
+     if (contentType === 'application/json' && this.customParsers.has(contentType)) {
+       return this.customParsers.get(ct).fn !== this[kDefaultJsonParse]
+     }
+     if (contentType === 'text/plain' && this.customParsers.has(contentType)) {
+       return this.customParsers.get(ct).fn !== defaultPlainTextParser
+     }
+   if (typeof contentType === 'string') {
+     contentType = new ContentType(contentType)
+   }
+   const ct = contentType.toString()
+   let parser = this.cache.get(ct)
+   parser = this.customParsers.get(ct)
+   if (parser !== undefined) {
+     this.cache.set(ct, parser)
--- lib/content-type.js
+ 'use strict'
+ const keyValuePairsReg = /([\w!#$%&'*+.^`|~-]+)=([^;]*)/gm
+ const typeNameReg = /^[\w!#$%&'*+.^`|~-]+$/
+ const subtypeNameReg = /^[\w!#$%&'*+.^`|~-]+\s*/
+ class ContentType {
+   constructor (headerValue) {
+     if (headerValue == null || headerValue === '' || headerValue === 'undefined') {
+       return
+     }
+     let sepIdx = headerValue.indexOf(';')
+     if (sepIdx === -1) {
+       sepIdx = headerValue.indexOf('/')
+       if (sepIdx === -1) {
+         return
+       }
+       const type = headerValue.slice(0, sepIdx).trimStart().toLowerCase()
+       const subtype = headerValue.slice(sepIdx + 1).trimEnd().toLowerCase()
+       if (
```
Removed test lines:
```
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].getParser('text/html').fn, first)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].getParser('text/html').fn, first)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 2)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 2)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].getParser('text').fn, first)
test/content-parser.test.js: t.assert.ifError(contentTypeParser.add('test', {}, first))
test/content-parser.test.js: t.assert.fail('should not be called')
test/content-parser.test.js: t.assert.ok('end')
test/custom-parser.1.test.js: t.assert.ok('called')
test/custom-parser.1.test.js: t.assert.ok(typeof body === 'string')
test/custom-parser.1.test.js: t.assert.strictEqual(result.status, 200)
test/custom-parser.1.test.js: t.assert.strictEqual(await result.text(), 'hello world')
```
Added test lines:
```
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].getParser('text/html').fn, first)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 1)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].getParser('text/html').fn, first)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 1)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 1)
test/content-parser.test.js: t.assert.strictEqual(fastify[keys.kContentTypeParser].cache.size, 1)
test/content-parser.test.js: t.assert.ifError(contentTypeParser.add('test/type', {}, first))
test/content-parser.test.js: t.assert.fail('shouldn\'t be called')
test/content-parser.test.js: t.assert.equal(error.message, 'The content type should be a string or a RegExp')
test/content-type.test.js: t.assert.equal(found.isEmpty, true)
test/content-type.test.js: t.assert.equal(found.isEmpty, true)
test/content-type.test.js: t.assert.equal(found.isEmpty, true)
```
Label: N — cache-size assertions on the parser are implementation details of normalisation   [revised with source diff]

## 18. GHSA-xw5p-hw6r-2j98 | npm fastify | CWE-400 (resource / DoS / memory)

https://github.com/fastify/fastify/commit/74c3157ca90c3ffed9e4434f63c2017471ec970e

Denial of service in fastify

What the fix changed in the source:
```
--- lib/validation.js
-     allErrors: true,
+     allErrors: false,
```
Removed test lines:
```
test/validation-error-handling.test.js: t.deepEqual(JSON.parse(res.payload), {
test/validation-error-handling.test.js: t.deepEqual(JSON.parse(res.payload), [{
test/validation-error-handling.test.js: t.deepEqual(res.payload, "Attached: Error: body should have required property 'name', body should have required property 'work'")
```
Added test lines:
```
test/validation-error-handling.test.js: t.deepEqual(res.json(), {
test/validation-error-handling.test.js: t.deepEqual(res.json(), [{
test/validation-error-handling.test.js: t.deepEqual(res.payload, "Attached: Error: body should have required property 'name'")
```
Label: Y — old test expected all validation errors reported (allErrors), the DoS-enabling behaviour; now only the first

## 19. GHSA-8h6m-wv39-239m | Go github.com/rancher/rancher | CWE-863 (authn / authz / session)

https://github.com/rancher/rancher/commit/7f16b596120dd382ce6e9ed0baf83bc23f633054

Rancher users who can create Projects can gain access to arbitrary projects

What the fix changed in the source:
```
--- pkg/api/norman/customization/globalnamespaceaccess/access_common.go
- 	v32 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
- 		return false, fmt.Errorf("No user found with ID %v", callerID)
- 		prtbs, err := ma.PrtbLister.List(pname, labels.NewSelector())
- 			return err
- 		clustersCovered := make(map[string]bool)
- 		prtbs, err := ma.PrtbLister.List(projectName, labels.NewSelector())
- 					if err = ma.Prtbs.DeleteNamespaced(projectName, prtb.Name, &v1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsGone(err) {
+ 	v32 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
+ 		return false, fmt.Errorf("no user found with ID %v", callerID)
+ 		p, err := ma.ProjectLister.Get(cname, pname)
+ 			return fmt.Errorf("unable to get project %s in namespace %s: %w", pname, cname, err)
+ 		}
+ 		backingNamespace := p.GetProjectBackingNamespace()
+ 		prtbs, err := ma.PrtbLister.List(backingNamespace, labels.NewSelector())
+ 		if err != nil {
+ 			return fmt.Errorf("unable to get PRTBs in namespace %s: %w", backingNamespace, err)
+ 		p, err := ma.ProjectLister.Get(clusterName, projectName)
+ 		if err != nil {
+ 			return fmt.Errorf("unable to get project %s in namespace %s: %w", projectName, clusterName, err)
+ 		}
+ 		backingNamespace := p.GetProjectBackingNamespace()
+ 		prtbs, err := ma.PrtbLister.List(backingNamespace, labels.NewSelector())
+ 					if err = ma.Prtbs.DeleteNamespaced(backingNamespace, prtb.Name, &v1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsGone(err) {
+ 		clustersCovered := make(map[string]bool)
--- pkg/api/norman/server/managementstored/setup.go
- 	setupScopedTypes(schemas)
- func setupScopedTypes(schemas *types.Schemas) {
- 			schema.Store = scoped.NewScopedStore(key, schema.Store)
+ 	setupScopedTypes(schemas, apiContext)
+ func setupScopedTypes(schemas *types.Schemas, management *config.ScaledContext) {
+ 	projectLister := management.Management.Projects("").Controller().Lister()
+ 			schema.Store = scoped.NewScopedStore(key, schema.Store, projectLister)
--- pkg/api/norman/store/scoped/store.go
- 	key string
- func NewScopedStore(key string, store types.Store) *Store {
- 				if !strings.HasSuffix(v, ":"+convert.ToString(data[client.ProjectFieldNamespaceId])) {
- 		key: key,
- 	if data != nil {
- 		parts := strings.Split(convert.ToString(data[s.key]), ":")
- 		data["namespaceId"] = parts[len(parts)-1]
+ 	v3 "github.com/rancher/rancher/pkg/generated/norman/management.cattle.io/v3"
+ 	key          string
+ 	projectCache v3.ProjectLister
+ func NewScopedStore(key string, store types.Store, pLister v3.ProjectLister) *Store {
+ 				if !strings.HasSuffix(v, ":"+convert.ToString(data[client.ProjectFieldNamespaceId])) && v != strings.Replace(convert.ToString(data[client.ProjectFieldNamespaceId]), "-", ":", 1) {
+ 		key:          key,
+ 		projectCache: pLister,
+ 	if data == nil {
+ 		return s.Store.Create(apiContext, schema, data)
+ 	}
+ 	clusterName, projectName, isProject := strings.Cut(convert.ToString(data[s.key]), ":")
+ 	if isProject {
+ 		p, err := s.projectCache.Get(clusterName, projectName)
+ 		if err != nil {
+ 			return nil, err
+ 		}
+ 		data[client.ProjectFieldNamespaceId] = p.GetProjectBackingNamespace()
+ 	} else {
+ 		data[client.ProjectFieldNamespaceId] = data[s.key]
```
Removed test lines:
```
pkg/controllers/management/auth/project_cluster/project_handler_test.go: assert.Equal(t, "p-abcdef", prtbs[0].Namespace)
```
Added test lines:
```
pkg/api/norman/store/scoped/store_test.go: want: nil,
pkg/api/norman/store/scoped/store_test.go: want: map[string]interface{}{
pkg/api/norman/store/scoped/store_test.go: want: map[string]interface{}{
pkg/api/norman/store/scoped/store_test.go: wantErr: true,
pkg/api/norman/store/scoped/store_test.go: want: map[string]interface{}{
pkg/api/norman/store/scoped/store_test.go: if (err != nil) != tt.wantErr {
pkg/api/norman/store/scoped/store_test.go: t.Errorf("Store.Create() error = %v, wantErr %v", err, tt.wantErr)
pkg/api/norman/store/scoped/store_test.go: t.Errorf("Store.Create() = %v, want %v", got, tt.want)
pkg/controllers/management/auth/crtb_handler_test.go: wantConditions: []v1.Condition{
pkg/controllers/management/auth/crtb_handler_test.go: wantErr: true,
pkg/controllers/management/auth/crtb_handler_test.go: wantErr: true,
pkg/controllers/management/auth/crtb_handler_test.go: wantErr: true,
```
Label: Y — fix looks PRTBs up in the project's backing namespace; old test asserted the project name is used as namespace   [revised with source diff]

## 20. GHSA-6wvf-f2vw-3425 | Go github.com/containers/image | CWE-354 (crypto / protocol / config)

https://github.com/containers/image/commit/e8948046055060605bd68289d406ce149590c33a

github.com/containers/image allows unexpected authenticated registry accesses

What the fix changed in the source:
```
--- storage/storage_dest.go
- 	if digest == "" {
- 		return false, private.ReusedBlob{}, errors.New(`Can not check for a blob with unknown digest`)
- 	}
- 	if err := digest.Validate(); err != nil {
- 		return false, private.ReusedBlob{}, fmt.Errorf("Can not check for a blob with invalid digest: %w", err)
- 	}
- 			Key:    signatureBigDataKey(instanceDigest),
- 			Key:    manifestBigDataKey(manifestDigest),
- 		Key:    manifestBigDataKey(s.manifestDigest),
+ 	if digest == "" {
+ 		return false, private.ReusedBlob{}, errors.New(`Can not check for a blob with unknown digest`)
+ 	}
+ 	if err := digest.Validate(); err != nil {
+ 		return false, private.ReusedBlob{}, fmt.Errorf("Can not check for a blob with invalid digest: %w", err)
+ 	}
+ 		key, err := signatureBigDataKey(instanceDigest)
+ 		if err != nil {
+ 			return err
+ 		}
+ 			Key:    key,
+ 		key, err := manifestBigDataKey(manifestDigest)
+ 		if err != nil {
+ 			return err
+ 		}
+ 			Key:    key,
+ 	key, err := manifestBigDataKey(s.manifestDigest)
+ 	if err != nil {
+ 		return err
+ 	}
+ 		Key:    key,
--- copy/progress_bars.go
- func (c *copier) createProgressBar(pool *mpb.Progress, partial bool, info types.BlobInfo, kind string, onComplete string) *progressBar {
- 	}
+ func (c *copier) createProgressBar(pool *mpb.Progress, partial bool, info types.BlobInfo, kind string, onComplete string) (*progressBar, error) {
+ 	if err := info.Digest.Validate(); err != nil { // digest.Digest.Encoded() panics on failure, so validate explicitly.
+ 		return nil, err
+ 	}
+ 	}, nil
--- copy/single.go
- 			bar := ic.c.createProgressBar(progressPool, false, srcInfo, "config", "done")
- 			func() { // A scope for defer
- 				bar := ic.c.createProgressBar(pool, false, types.BlobInfo{Digest: reusedBlob.Digest, Size: 0}, "blob", "skipped: already exists")
- 			}()
- 		if reused, blobInfo := func() (bool, types.BlobInfo) { // A scope for defer
- 			bar := ic.c.createProgressBar(pool, true, srcInfo, "blob", "done")
- 				return true, updatedBlobInfoFromUpload(srcInfo, uploadedBlob)
- 			return false, types.BlobInfo{}
- 		}(); reused {
- 		bar := ic.c.createProgressBar(pool, false, srcInfo, "blob", "done")
+ 			bar, err := ic.c.createProgressBar(progressPool, false, srcInfo, "config", "done")
+ 			if err != nil {
+ 				return types.BlobInfo{}, err
+ 			}
+ 			if err := func() error { // A scope for defer
+ 				bar, err := ic.c.createProgressBar(pool, false, types.BlobInfo{Digest: reusedBlob.Digest, Size: 0}, "blob", "skipped: already exists")
+ 				if err != nil {
+ 					return err
+ 				}
+ 				return nil
```
Removed test lines:
```
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/manifest.json", dirRef.manifestPath(nil))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+dhex.Encoded()+".manifest.json", dirRef.manifestPath(&dhex))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+hex, dirRef.layerPath("sha256:"+hex))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/signature-1", dirRef.signaturePath(0, nil))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/signature-10", dirRef.signaturePath(9, nil))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+dhex.Encoded()+".signature-1", dirRef.signaturePath(0, &dhex))
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+dhex.Encoded()+".signature-10", dirRef.signaturePath(9, &dhex))
```
Added test lines:
```
directory/directory_test.go: require.NoError(t, err)
directory/directory_transport_test.go: require.NoError(t, err)
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/manifest.json", res)
directory/directory_transport_test.go: require.NoError(t, err)
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+dhex.Encoded()+".manifest.json", res)
directory/directory_transport_test.go: assert.Error(t, err)
directory/directory_transport_test.go: require.NoError(t, err)
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/"+hex, res)
directory/directory_transport_test.go: assert.Error(t, err)
directory/directory_transport_test.go: require.NoError(t, err)
directory/directory_transport_test.go: assert.Equal(t, tmpDir+"/signature-1", res)
directory/directory_transport_test.go: require.NoError(t, err)
```
Label: N — API changed to return errors; path expectations are unchanged

## 21. GHSA-c92w-72c5-9x59 | Go k8s.io/kube-state-metrics | CWE-200 (information exposure)

https://github.com/kubernetes/kube-state-metrics/commit/03122fe3e2df49a9a7298b8af921d3c37c430f7f

kube-state-metrics may expose secret content in metrics

What the fix changed in the source:
```
--- internal/store/certificatesigningrequest.go
- 		{
- 			Name: "kube_certificatesigningrequest_annotations",
- 			Type: metric.Gauge,
- 			Help: "Kubernetes annotations converted to Prometheus labels.",
- 			GenerateFunc: wrapCSRFunc(func(j *certv1beta1.CertificateSigningRequest) *metric.Family {
- 				annotationKeys, annotationValues := kubeAnnotationsToPrometheusLabels(j.Annotations)
- 				return &metric.Family{
- 					Metrics: []*metric.Metric{
- 						{
- 							LabelKeys:   annotationKeys,
- 							LabelValues: annotationValues,
- 							Value:       1,
- 						},
- 					},
- 				}
--- internal/store/configmap.go
- 		{
- 			Name: "kube_configmap_annotations",
- 			Type: metric.Gauge,
- 			Help: "Kubernetes annotations converted to Prometheus labels.",
- 			GenerateFunc: wrapConfigMapFunc(func(c *v1.ConfigMap) *metric.Family {
- 				annotationKeys, annotationValues := kubeAnnotationsToPrometheusLabels(c.Annotations)
- 				return &metric.Family{
- 					Metrics: []*metric.Metric{
- 						{
- 							LabelKeys:   annotationKeys,
- 							LabelValues: annotationValues,
- 							Value:       1,
- 						},
- 					},
- 				}
--- internal/store/cronjob.go
- 		{
- 			Name: "kube_cronjob_annotations",
- 			Type: metric.Gauge,
- 			Help: "Kubernetes annotations converted to Prometheus labels.",
- 			GenerateFunc: wrapCronJobFunc(func(j *batchv1beta1.CronJob) *metric.Family {
- 				annotationKeys, annotationValues := kubeAnnotationsToPrometheusLabels(j.Annotations)
- 				return &metric.Family{
- 					Metrics: []*metric.Metric{
- 						{
- 							LabelKeys:   annotationKeys,
- 							LabelValues: annotationValues,
- 							Value:       1,
- 						},
- 					},
- 				}
--- internal/store/daemonset.go
- 		{
- 			Name: "kube_daemonset_annotations",
- 			Type: metric.Gauge,
- 			Help: "Kubernetes annotations converted to Prometheus labels.",
- 			GenerateFunc: wrapDaemonSetFunc(func(d *v1.DaemonSet) *metric.Family {
- 				annotationKeys, annotationValues := kubeAnnotationsToPrometheusLabels(d.Annotations)
- 				return &metric.Family{
- 					Metrics: []*metric.Metric{
- 						{
- 							LabelKeys:   annotationKeys,
- 							LabelValues: annotationValues,
```
Removed test lines:
```
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/configmap_test.go: MetricNames: []string{"kube_configmap_info", "kube_configmap_metadata_resource_version", "kube_configmap_annotations"},
internal/store/configmap_test.go: MetricNames: []string{"kube_configmap_info", "kube_configmap_created", "kube_configmap_metadata_resource_version", "kube_configmap_annotations"},
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_next_schedule_time", "kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kub
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kube_cronjob_created", "kube_cronjob_l
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_next_schedule_time", "kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kub
internal/store/ingress_test.go: MetricNames: []string{"kube_ingress_info", "kube_ingress_metadata_resource_version", "kube_ingress_created", "kube_ingress_labels", "kube_ingress_path", "kube_ingress_annotations"},
```
Added test lines:
```
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/certificatesigningrequest_test.go: MetricNames: []string{"kube_certificatesigningrequest_created", "kube_certificatesigningrequest_condition", "kube_certificatesigningrequest_labels", "kube_certificatesign
internal/store/configmap_test.go: MetricNames: []string{"kube_configmap_info", "kube_configmap_metadata_resource_version"},
internal/store/configmap_test.go: MetricNames: []string{"kube_configmap_info", "kube_configmap_created", "kube_configmap_metadata_resource_version"},
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_next_schedule_time", "kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kub
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kube_cronjob_created", "kube_cronjob_l
internal/store/cronjob_test.go: MetricNames: []string{"kube_cronjob_next_schedule_time", "kube_cronjob_spec_starting_deadline_seconds", "kube_cronjob_status_active", "kube_cronjob_spec_suspend", "kube_cronjob_info", "kub
internal/store/ingress_test.go: MetricNames: []string{"kube_ingress_info", "kube_ingress_metadata_resource_version", "kube_ingress_created", "kube_ingress_labels", "kube_ingress_path"},
```
Label: Y — old expected metric list included the annotation metrics that leak secrets

## 22. GHSA-4ph6-mjv7-3fq6 | Go github.com/tinfoil-factory/netfoil | CWE-117 (input validation / injection)

https://github.com/tinfoil-factory/netfoil/commit/817f664c61aa64cbe0dbfcdfc05c16602b422e5b

netfoil vulnerable to improper handling of untrusted DoH response data

What the fix changed in the source:
```
--- internal/dns/dns_https.go
- 	parts := make([]string, 0)
- 		parts = append(parts, string(part))
- 	return parts, nil
+ 	alpnSet := make(map[string]struct{})
+ 	result := make([]string, 0)
+ 		alpn := string(part)
+ 		switch alpn {
+ 		case "h2":
+ 			_, found := alpnSet[alpn]
+ 			if !found {
+ 				result = append(result, alpn)
+ 				alpnSet[alpn] = struct{}{}
+ 			}
+ 		case "h3":
+ 			_, found := alpnSet[alpn]
+ 			if !found {
+ 				result = append(result, alpn)
+ 				alpnSet[alpn] = struct{}{}
+ 			}
+ 		default:
+ 		}
+ 	return result, nil
```
Removed test lines:
```
internal/dns/dns_https_test.go: if record.ALPN[0] == "h2" {
internal/dns/dns_https_test.go: t.Fatalf("alpn does not match, expected 'h2', got %s", record.ALPN[0])
internal/dns/dns_https_test.go: if record.ALPN[1] == "h3" {
internal/dns/dns_https_test.go: t.Fatalf("alpn does not match, expected 'h2', got %s", record.ALPN[0])
```
Added test lines:
```
internal/dns/dns_https_test.go: if record.ALPN[0] != "h3" {
internal/dns/dns_https_test.go: t.Fatalf("alpn does not match, expected 'h3', got %s", record.ALPN[0])
internal/dns/dns_https_test.go: if record.ALPN[1] != "h2" {
internal/dns/dns_https_test.go: t.Fatalf("alpn does not match, expected 'h2', got %s", record.ALPN[1])
```
Label: N — ALPN ordering and assertion logic rewritten; not the injection

## 23. GHSA-rm8v-mxj3-5rmq | Go github.com/lestrrat-go/jwx/v2 |  (other / unspecified)

https://github.com/lestrrat-go/jwx/commit/d9ddbc8e5009cfdd8c28413390b67afa7f576dd6

github.com/lestrrat-go/jwx vulnerable to Potential Padding Oracle Attack

What the fix changed in the source:
```
--- internal/jose/jose.go
+ 	"bufio"
+ type AlgorithmSet struct {
+ 	data map[string]struct{}
+ }
+ func NewAlgorithmSet() *AlgorithmSet {
+ 	return &AlgorithmSet{
+ 		data: make(map[string]struct{}),
+ 	}
+ }
+ func (set *AlgorithmSet) Add(s string) {
+ 	set.data[s] = struct{}{}
+ }
+ func (set *AlgorithmSet) Has(s string) bool {
+ 	_, ok := set.data[s]
+ 	return ok
+ }
+ func Algorithms(ctx context.Context, t *testing.T) (*AlgorithmSet, error) {
+ 	var buf bytes.Buffer
+ 	if err := RunJoseCommand(ctx, t, []string{"alg"}, &buf, nil); err != nil {
+ 		return nil, errors.Wrap(err, `failed to generate jose tool's supported algorithms`)
+ 	}
+ 	set := NewAlgorithmSet()
+ 	scanner := bufio.NewScanner(&buf)
+ 	for scanner.Scan() {
+ 		alg := scanner.Text()
--- jwa/elliptic_gen.go
--- jwa/internal/cmd/gentypes/main.go
- 			comment:  ` EllipticCurveAlgorithm represents the algorithms used for EC keys`,
+ 			comment:  `EllipticCurveAlgorithm represents the algorithms used for EC keys`,
--- jwe/internal/aescbc/aescbc.go
- func unpad(buf []byte, n int) ([]byte, error) {
- 	lbuf := len(buf)
- 	rem := lbuf % n
- 	if rem != 0 {
- 		return nil, errors.Errorf("input buffer must be multiple of block size %d", n)
- 	last := buf[lbuf-1]
- 	expected := int(last)
- 	if expected == 0 || /* we _have_ to have padding here. therefore, 0x0 is not an option */
- 		expected > n || /* we also must make sure that we don't go over the block size (n) */
- 		expected > lbuf /* finally, it can't be more than the buffer itself. unlikely, but could happen */ {
- 		return nil, fmt.Errorf(`invalid padding byte at the end of buffer`)
- 	for i := 1; i < expected; i++ {
- 		if buf[lbuf-i] != last {
- 			return nil, errors.New(`invalid padding`)
- 		}
+ func extractPadding(payload []byte) (toRemove int, good byte) {
+ 	if len(payload) < 1 {
+ 		return 0, 0
+ 	paddingLen := payload[len(payload)-1]
+ 	t := uint(len(payload)) - uint(paddingLen)
+ 	good = byte(int32(^t) >> 31)
+ 	toCheck := 256
+ 	if toCheck > len(payload) {
+ 		toCheck = len(payload)
+ 	}
+ 	for i := 1; i <= toCheck; i++ {
+ 		t := uint(paddingLen) - uint(i)
+ 		mask := byte(int32(^t) >> 31)
+ 		b := payload[len(payload)-i]
```
Removed test lines:
```
jwe/internal/aescbc/aescbc_test.go: if !assert.NoError(t, err, "Unpad return successfully") {
```
Added test lines:
```
jwe/internal/aescbc/aescbc_test.go: if !assert.Equal(t, 1, int(good)&1, "padding should be good") {
jwx_test.go: require.NoError(t, err)
```
Label: N — the unpad API changed to a constant-time return value

## 24. GHSA-jmvp-698c-4x3w | Go github.com/argoproj/argo-cd | CWE-400 (resource / DoS / memory)

https://github.com/argoproj/argo-cd/commit/46c0c0b64deaab1ece70cb701030b76668ad0cdc

Argo CD Unauthenticated Denial of Service (DoS) Vulnerability via /api/webhook Endpoint

What the fix changed in the source:
```
--- server/server.go
- 	acdWebhookHandler := webhook.NewHandler(a.Namespace, a.ArgoCDServerOpts.ApplicationNamespaces, a.AppClientset, a.settings, a.settingsMgr, repocache.NewCache(a.Cache.GetCache(), 24*time.Hour, 3*time
+ 	acdWebhookHandler := webhook.NewHandler(a.Namespace, a.ArgoCDServerOpts.ApplicationNamespaces, a.AppClientset, a.settings, a.settingsMgr, repocache.NewCache(a.Cache.GetCache(), 24*time.Hour, 3*time
--- util/settings/settings.go
- var (
- 	sourceTypeToEnableGenerationKey = map[v1alpha1.ApplicationSourceType]string{
- 		v1alpha1.ApplicationSourceTypeKustomize: "kustomize.enable",
- 		v1alpha1.ApplicationSourceTypeHelm:      "helm.enable",
- 		v1alpha1.ApplicationSourceTypeDirectory: "jsonnet.enable",
- 	}
+ 	settingsWebhookMaxPayloadSizeMB = "webhook.maxPayloadSizeMB"
+ const (
+ 	defaultMaxWebhookPayloadSize = int64(1) * 1024 * 1024 * 1024
+ var sourceTypeToEnableGenerationKey = map[v1alpha1.ApplicationSourceType]string{
+ 	v1alpha1.ApplicationSourceTypeKustomize: "kustomize.enable",
+ 	v1alpha1.ApplicationSourceTypeHelm:      "helm.enable",
+ 	v1alpha1.ApplicationSourceTypeDirectory: "jsonnet.enable",
+ }
+ func (mgr *SettingsManager) GetMaxWebhookPayloadSize() int64 {
+ 	argoCDCM, err := mgr.getConfigMap()
+ 	if err != nil {
+ 		return defaultMaxWebhookPayloadSize
+ 	}
+ 	if argoCDCM.Data[settingsWebhookMaxPayloadSizeMB] == "" {
+ 		return defaultMaxWebhookPayloadSize
+ 	}
+ 	maxPayloadSizeMB, err := strconv.ParseInt(argoCDCM.Data[settingsWebhookMaxPayloadSizeMB], 10, 64)
+ 	if err != nil {
+ 		log.Warnf("Failed to parse '%s' key: %v", settingsWebhookMaxPayloadSizeMB, err)
+ 		return defaultMaxWebhookPayloadSize
+ 	}
+ 	return maxPayloadSizeMB * 1024 * 1024
+ }
--- util/webhook/webhook.go
- func NewHandler(namespace string, applicationNamespaces []string, appClientset appclientset.Interface, set *settings.ArgoCDSettings, settingsSrc settingsSource, repoCache *cache.Cache, serverCache *
+ const payloadQueueSize = 50000
+ 	queue                  chan interface{}
+ 	maxWebhookPayloadSizeB int64
+ func NewHandler(namespace string, applicationNamespaces []string, appClientset appclientset.Interface, set *settings.ArgoCDSettings, settingsSrc settingsSource, repoCache *cache.Cache, serverCache *
+ 		queue:                  make(chan interface{}, payloadQueueSize),
+ 		maxWebhookPayloadSizeB: maxWebhookPayloadSizeB,
+ 	r.Body = http.MaxBytesReader(w, r.Body, a.maxWebhookPayloadSizeB)
+ 		if err.Error() == "error parsing payload" {
+ 			msg := fmt.Sprintf("Webhook processing failed: The payload is either too large or corrupted. Please check the payload size (must be under %v MB) and ensure it is valid JSON", a.maxWebhookPayloadS
+ 			log.WithField(common.SecurityField, common.SecurityHigh).Warn(msg)
+ 			http.Error(w, msg, http.StatusBadRequest)
+ 			return
+ 		}
```
Removed test lines:
```
util/webhook/webhook_test.go: assert.Equal(t, w.Code, http.StatusBadRequest)
util/webhook/webhook_test.go: expectedLogResult := "Webhook processing failed: error parsing payload"
```
Added test lines:
```
util/webhook/webhook_test.go: assert.Equal(t, http.StatusBadRequest, w.Code)
util/webhook/webhook_test.go: expectedLogResult := "Webhook processing failed: The payload is either too large or corrupted. Please check the payload size (must be under 1024 MB) and ensure it is valid JSON"
util/webhook/webhook_test.go: require.NoError(t, err)
util/webhook/webhook_test.go: assert.Equal(t, http.StatusBadRequest, w.Code)
util/webhook/webhook_test.go: expectedLogResult := "Webhook processing failed: The payload is either too large or corrupted. Please check the payload size (must be under 0 MB) and ensure it is valid JSON"
util/webhook/webhook_test.go: assert.Equal(t, expectedLogResult, hook.LastEntry().Message)
```
Label: N — log message text changed for the same rejected payload

## 25. GHSA-hjfh-p8f5-24wr | PyPI ethyca-fides | CWE-862 (authn / authz / session)

https://github.com/ethyca/fides/commit/2ffd125e1089a09b84c27fb5279a05960cbf2452

Fides Webserver API is Vulnerable to OAuth Client Privilege Escalation

What the fix changed in the source:
```
--- src/fides/api/api/v1/endpoints/oauth_endpoints.py
- from fides.api.oauth.utils import verify_oauth_client
-     dependencies=[Security(verify_oauth_client, scopes=[CLIENT_CREATE])],
-             status_code=HTTP_422_UNPROCESSABLE_ENTITY,
-     dependencies=[Security(verify_oauth_client, scopes=[CLIENT_UPDATE])],
-             status_code=HTTP_422_UNPROCESSABLE_ENTITY,
+     HTTP_403_FORBIDDEN,
+ from fides.api.oauth.utils import verify_client_can_assign_scopes, verify_oauth_client
+     request: Request,
+     requesting_client: ClientDetail = Security(
+         verify_oauth_client, scopes=[CLIENT_CREATE]
+     ),
+             status_code=HTTP_403_FORBIDDEN,
+     verify_client_can_assign_scopes(request, requesting_client, scopes, db)
+     request: Request,
+     requesting_client: ClientDetail = Security(
+         verify_oauth_client, scopes=[CLIENT_UPDATE]
+     ),
+             status_code=HTTP_403_FORBIDDEN,
+     verify_client_can_assign_scopes(request, requesting_client, scopes, db)
--- src/fides/api/oauth/utils.py
- from fastapi import Depends, HTTPException, Security
- from starlette.status import HTTP_404_NOT_FOUND
- from fides.api.oauth.roles import get_scopes_from_roles
+ from fastapi import Depends, HTTPException, Request, Security
+ from starlette.status import HTTP_403_FORBIDDEN, HTTP_404_NOT_FOUND
+ from fides.api.oauth.roles import ROLES_TO_SCOPES_MAPPING, get_scopes_from_roles
+ def get_client_effective_scopes(client: "ClientDetail") -> List[str]:
+     Get all scopes available to a client, including both direct scopes and role-derived scopes.
+     Args:
+         client: The ClientDetail instance
+     Returns:
+         List of scope strings that the client has access to
+     effective_scopes = set()
+     if client.scopes:
+         effective_scopes.update(client.scopes)
+     if client.roles:
+         for role in client.roles:
+             role_scopes = ROLES_TO_SCOPES_MAPPING.get(role, [])
+             effective_scopes.update(role_scopes)
+     user = getattr(client, "user", None)  # Use getattr to avoid mypy attr-defined error
+     if user and hasattr(user, "permissions") and user.permissions:
+         effective_scopes.update(user.permissions.total_scopes)
+     return sorted(list(effective_scopes))
+ def verify_client_can_assign_scopes(
+     request: "Request",
+     requesting_client: "ClientDetail",
+     scopes: List[str],
+     db: "Session",
```
Removed test lines:
```
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert 422 == response.status_code
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert 422 == response.status_code
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert oauth_client.scopes == ["storage:read"]
```
Added test lines:
```
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert 403 == response.status_code
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert 403 == response.status_code
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert oauth_client.scopes == [STORAGE_READ]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert response.status_code == 403
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert "Cannot assign scopes that you do not have" in response_data["detail"]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert "storage:create_or_update" in response_data["detail"]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert response.status_code == 403
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert "Cannot assign scopes that you do not have" in response_data["detail"]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert scope in response_data["detail"]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert response.status_code == 403
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert "Cannot assign scopes that you do not have" in response_data["detail"]
tests/ops/api/v1/endpoints/test_oauth_endpoints.py: assert (
```
Label: N — status code 422 changed to 403 for an already rejected request

## 26. GHSA-4427-7f3w-mqv6 | PyPI keystone | CWE-311, CWE-863 (crypto / protocol / config)

https://github.com/openstack/keystone/commit/37e9907a176dad6843819b1bec4946c3aecc4548

OpenStack Keystone V3 /credentials endpoint policy logic allows to change credentials owner or target project ID

What the fix changed in the source:
```
--- keystone/api/_shared/EC2_S3_Resource.py
-             trust_id=loaded.get('trust_id')
-         roles = PROVIDERS.assignment_api.get_roles_for_user_and_project(
-             user_ref['id'], project_ref['id'])
-             user_id=user_ref['id'], method_names=method_names,
-             project_id=project_ref['id'])
+             trust_id=loaded.get('trust_id'),
+             app_cred_id=loaded.get('app_cred_id'),
+             access_token_id=loaded.get('access_token_id')
+         trustee_user_id = None
+         auth_context = None
+         if cred_data['trust_id']:
+             trust = PROVIDERS.trust_api.get_trust(cred_data['trust_id'])
+             roles = [r['id'] for r in trust['roles']]
+             if trust['impersonation'] is True:
+                 trustee_user_id = trust['trustee_user_id']
+         elif cred_data['app_cred_id']:
+             ac_client = PROVIDERS.application_credential_api
+             app_cred = ac_client.get_application_credential(
+                 cred_data['app_cred_id'])
+             roles = [r['id'] for r in app_cred['roles']]
+         elif cred_data['access_token_id']:
+             access_token = PROVIDERS.oauth_api.get_access_token(
+                 cred_data['access_token_id'])
+             roles = jsonutils.loads(access_token['role_ids'])
+             auth_context = {'access_token_id': cred_data['access_token_id']}
+         else:
+             roles = PROVIDERS.assignment_api.get_roles_for_user_and_project(
+                 user_ref['id'], project_ref['id'])
+         if trustee_user_id:
+             user_id = trustee_user_id
--- keystone/api/credentials.py
-     def _assign_unique_id(self, ref, trust_id=None):
-             try:
-                 blob = jsonutils.loads(ref.get('blob'))
-             except (ValueError, TabError):
-                 raise exception.ValidationError(
-                     message=_('Invalid blob in credential'))
-             if not blob or not isinstance(blob, dict):
-                 raise exception.ValidationError(attribute='blob',
-                                                 target='credential')
-             if blob.get('access') is None:
-                 raise exception.ValidationError(attribute='access',
-                                                 target='credential')
-             self._normalize_dict(credential), trust_id=trust_id)
-         PROVIDERS.credential_api.get_credential(credential_id)
+     def _validate_blob_json(self, ref):
+         try:
+             blob = jsonutils.loads(ref.get('blob'))
+         except (ValueError, TabError):
+             raise exception.ValidationError(
+                 message=_('Invalid blob in credential'))
+         if not blob or not isinstance(blob, dict):
+             raise exception.ValidationError(attribute='blob',
+                                             target='credential')
+         if blob.get('access') is None:
+             raise exception.ValidationError(attribute='access',
+                                             target='credential')
+         return blob
+     def _assign_unique_id(
```
Removed test lines:
```
keystone/tests/unit/test_v3_credential.py: self.assertValidTokenResponse(r)
```
Added test lines:
```
keystone/tests/unit/test_v3_credential.py: self.assertValidTokenResponse(r)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref)
keystone/tests/unit/test_v3_credential.py: self.assertIn(self.role_id, ec2_roles)
keystone/tests/unit/test_v3_credential.py: self.assertNotIn(role_id, ec2_roles)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref=ret_ref)
keystone/tests/unit/test_v3_credential.py: self.assertEqual(hashlib.sha256(access).hexdigest(),
keystone/tests/unit/test_v3_credential.py: self.assertIn(self.role_id, ec2_roles)
keystone/tests/unit/test_v3_credential.py: self.assertNotIn(role_id, ec2_roles)
keystone/tests/unit/test_v3_credential.py: self.assertValidCredentialResponse(r, ref=ret_ref)
```
Label: N — assertion moved

## 27. GHSA-w429-xc55-hc48 | PyPI nova | CWE-200 (information exposure)

https://github.com/openstack/nova/commit/25e761acd56d4c820273fc0245ada06c500c1637

OpenStack Nova host data leak to vm instance in rescue mode

What the fix changed in the source:
```
--- nova/exception.py
+ class InvalidDiskInfo(Invalid):
+     msg_fmt = _("Disk info file is invalid: %(reason)s")
+ class DiskInfoReadWriteFail(Invalid):
+     msg_fmt = _("Failed to read or write disk info file: %(reason)s")
--- nova/utils.py
+ def chown(path, owner_uid=None):
+     :param owner_uid: UID of owner (defaults to current user)
+     if owner_uid is None:
+         owner_uid = os.getuid()
+     orig_uid = os.stat(path).st_uid
+     if orig_uid != owner_uid:
+         execute('chown', owner_uid, path, run_as_root=True)
--- nova/virt/libvirt/imagebackend.py
-             data = images.qemu_img_info(self.path)
-             self.driver_format = data.file_format or 'raw'
+         self.disk_info_path = None
+     def _get_driver_format(self):
+         return self.driver_format
+     def resolve_driver_format(self):
+         First checks self.disk_info_path for an entry.
+         If it's not there, calls self._get_driver_format(), and then
+         stores the result in self.disk_info_path
+         See https://bugs.launchpad.net/nova/+bug/1221190
+         def _dict_from_line(line):
+             if not line:
+                 return {}
+             try:
+                 return jsonutils.loads(line)
+             except (TypeError, ValueError) as e:
+                 msg = (_("Could not load line %(line)s, got error "
+                         "%(error)s") %
+                         {'line': line, 'error': unicode(e)})
+                 raise exception.InvalidDiskInfo(reason=msg)
+         @utils.synchronized(self.disk_info_path, external=False,
+                             lock_path=self.lock_path)
+         def write_to_disk_info_file():
+             fd = os.open(self.disk_info_path, os.O_RDWR | os.O_CREAT, 0o644)
+             with os.fdopen(fd, "r+") as disk_info_file:
+                 line = disk_info_file.read().rstrip()
+                 dct = _dict_from_line(line)
```
Removed test lines:
```
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(),
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(), [])
```
Added test lines:
```
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(),
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(), [])
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(driver_format, 'raw')
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(driver_format, 'qcow2')
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(),
nova/tests/virt/libvirt/test_imagebackend.py: self.assertEqual(fake_processutils.fake_execute_get_log(), [])
```
Label: Y — fix stops re-probing the image format; old test asserted the probing command log   [revised with source diff]

## 28. GHSA-wvqv-fj8w-qmhm | PyPI django | CWE-73 (input validation / injection)

https://github.com/django/django/commit/115ffd0463a765ab1cc93de18e94b5459b8a300e

Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing

What the fix changed in the source:
```
--- django/contrib/gis/db/models/fields.py
-         elif is_candidate:
-         elif isinstance(value, dict):
-             try:
-                 return gdal.GDALRaster(value)
-             except GDALException:
-                 raise ValueError(
-                     "Couldn't create spatial object from lookup value '%s'." % value
-                 )
-             raster = self.get_raster_prep_value(obj, is_candidate)
-                 raise ValueError(
+ from django.contrib.gis.gdal.raster.const import VSI_FILESYSTEM_PREFIX
+ from django.contrib.gis.gdal.raster.source import DisallowedRasterLookup
+ from django.contrib.gis.geometry import json_regex
+         Unless the user opts in by wrapping values in a GDALRaster, raise
+         DisallowedRasterLookup for values that fetch or write to disk.
+         gdal.GDALRaster.check_raster_lookup_value(value)
+         if is_candidate:
+         return None
+             raster = None
+             blocked_err = None
+             try:
+                 raster = self.get_raster_prep_value(obj, is_candidate)
+             except DisallowedRasterLookup as err:
+                 if isinstance(obj, dict):
+                     raise err
+                 blocked_err = err
+                 except (TypeError, ValueError) as err:
+                     if isinstance(obj, str) and obj.startswith(VSI_FILESYSTEM_PREFIX):
+                         raise blocked_err
+                     raise err
+                     if isinstance(obj, str) and json_regex.match(obj):
+                         raise blocked_err
+                 msg = (
+                 raise blocked_err or ValueError(msg)
--- django/contrib/gis/gdal/raster/source.py
-         if isinstance(ds_input, str) and json_regex.match(ds_input):
-             ds_input = json.loads(ds_input)
-         if isinstance(ds_input, (str, Path)):
-             ds_input = str(ds_input)
+ from django.core.exceptions import SuspiciousOperation
+ class DisallowedRasterLookup(SuspiciousOperation):
+     Types that force GDALRaster to open in write mode (dict) or values that
+     could be virtual filesystem paths (str) are not allowed in lookup contexts.
+     Instead, wrap values in GDALRaster explicitly.
+         ds_input = self._preprocess_input(ds_input)
+         if isinstance(ds_input, str):
+     @classmethod
+     def _preprocess_input(cls, ds_input):
+         Preprocess json and Path inputs. This converts json strings to
+         dictionaries, which are then parsed just like direct dictionary inputs.
+         This also stringifies Path objects.
+         if isinstance(ds_input, str) and json_regex.match(ds_input):
+             ds_input = json.loads(ds_input)
+         if isinstance(ds_input, Path):
+             ds_input = str(ds_input)
+         return ds_input
+     @classmethod
+     def check_raster_lookup_value(cls, ds_input):
+         Raise DisallowedRasterLookup for values inappropriate in lookups:
```
Removed test lines:
```
tests/gis_tests/rasterapp/test_rasterfield.py: self.assertEqual(qs.count(), 1)
tests/gis_tests/rasterapp/test_rasterfield.py: self.assertEqual(qs.count(), 1)
tests/gis_tests/rasterapp/test_rasterfield.py: with self.assertRaisesMessage(ValueError, msg):
```
Added test lines:
```
tests/gis_tests/geoadmin/tests.py: with self.assertRaisesMessage(SuspiciousOperation, msg):
tests/gis_tests/geoapp/tests.py: self.assertRaisesMessage(DisallowedRasterLookup, msg),
tests/gis_tests/geoapp/tests.py: with self.subTest(obj=obj), self.assertRaisesMessage(ValueError, msg):
tests/gis_tests/test_geoforms.py: self.assertRaisesMessage(ValidationError, "Invalid geometry value."),
```
Label: Y — fix disallows raster lookups from file/URL strings; old tests asserted such lookups return results   [revised with source diff]

## 29. GHSA-xp97-6w7r-4cjc | PyPI keystone |  (other / unspecified)

https://github.com/openstack/keystone/commit/628149b3dc6b58b91fd08e6ca8d91c728ccb8626

OpenStack Keystone token expiration issues

What the fix changed in the source:
```
--- keystone/identity/core.py
-         user_ref = self.update_user(context, user_id, user)
-         try:
-             for token_id in self.token_api.list_tokens(context, user_id):
-                 self.token_api.delete_token(context, token_id)
-         except exception.NotImplemented:
-             LOG.warning('Password changed for %s, but existing tokens remain '
-                         'valid' % user_id)
-         return user_ref
+         if user.get('password') or user.get('enabled', True) == False:
+             try:
+                 for token_id in self.token_api.list_tokens(context, user_id):
+                     self.token_api.delete_token(context, token_id)
+             except exception.NotImplemented:
+                 LOG.warning('User %s status has changed, but existing tokens '
+                             'remain valid' % user_id)
+         return self.update_user(context, user_id, user)
--- keystone/service.py
-                     raise exception.Forbidden(message='User has been disabled')
+ LOG = logging.getLogger(__name__)
+                     LOG.warning('User %s is disabled' % user_id)
+                     raise exception.Unauthorized()
+             current_user_ref = self.identity_api.get_user(
+                                                     context=context,
+                                                     user_id=user_ref['id'])
+             if not current_user_ref.get('enabled', True):
+                 LOG.warning('User %s is disabled' % user_ref['id'])
+                 raise exception.Unauthorized()
```
Removed test lines:
```
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.AuthorizationFailure,
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.AuthorizationFailure,
```
Added test lines:
```
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.Unauthorized,
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.Unauthorized,
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.Unauthorized,
tests/test_keystoneclient.py: self.assertRaises(client_exceptions.Unauthorized,
```
Label: N — exception class changed for the same failure

## 30. GHSA-2m8g-3cmr-wg3w | PyPI djangorestframework | CWE-400, CWE-770 (resource / DoS / memory)

https://github.com/encode/django-rest-framework/commit/82ef7b7e4e0a73ba5c489b465fae7e76d948da4e

Django REST framework: Potential bypass of Django `DATA_UPLOAD_MAX_MEMORY_SIZE` when parsing oversized JSON and urlencoded request bodies via DRF `request.data`

What the fix changed in the source:
```
--- rest_framework/request.py
+         from rest_framework.parsers import FormParser, JSONParser
+         if isinstance(parser, (JSONParser, FormParser)):
+             stream = io.BytesIO(self.body)
```
Removed test lines:
```
tests/test_request.py: with pytest.raises(RawPostDataException):
```
Added test lines:
```
tests/test_request.py: with self.assertRaisesMessage(RequestDataTooBig, self.expected_message):
tests/test_request.py: with self.assertRaisesMessage(RequestDataTooBig, self.expected_message):
tests/test_request.py: assert json_request.data == {'qwerty': 'uiop'}
tests/test_request.py: assert form_request.data['qwerty'] == 'uiop'
tests/test_request.py: assert request.data['upload'].size == 32
tests/test_request.py: assert request.data == content
tests/test_request.py: assert not hasattr(request._request, '_body')
tests/test_request.py: assert response.data == {'a': 'b'}
```
Label: N — exception expectation changed; not the size-limit bypass itself

## 31. GHSA-fm8p-53ww-hf6w | npm @bytebase/dbhub | CWE-306, CWE-346 (authn / authz / session)

https://github.com/bytebase/dbhub/commit/5bf5c3242a22e94871dfdf53913c84a5025b7381

DBHub HTTP transport DNS rebinding allows unauthenticated browser-origin SQL execution

What the fix changed in the source:
```
--- src/config/env.ts
+ export function resolveAllowedHosts(): { hosts: string[]; source: string } {
+   const args = parseCommandLineArgs();
+   const cliValue = requireFlagValue("allowed-hosts", args, "db.internal,app.example.com");
+   if (cliValue !== undefined) {
+     return { hosts: splitHostList(cliValue), source: "command line argument" };
+   }
+   const envValue = process.env.DBHUB_ALLOWED_HOSTS?.trim();
+   if (envValue) {
+     return { hosts: splitHostList(envValue), source: "environment variable" };
+   }
+   return { hosts: [], source: "default" };
+ }
+ function splitHostList(value: string): string[] {
+   return value
+     .split(",")
+     .map((h) => h.trim())
+     .filter((h) => h.length > 0);
+ }
--- src/server.ts
- import { resolveTransport, resolvePort, resolveHost, resolveSourceConfigs, isDemoMode } from "./config/env.js";
- import { validateOrigin } from "./utils/cross-origin.js";
-         const result = validateOrigin(origin, req.headers.host);
+ import { resolveTransport, resolvePort, resolveHost, resolveAllowedHosts, resolveSourceConfigs, isDemoMode } from "./config/env.js";
+ import { validateOrigin, buildAllowedHosts, getSelfHosts, ALLOW_ANY_HOST } from "./utils/cross-origin.js";
+     const allowedHosts =
+       transportData.type === "http"
+         ? buildAllowedHosts(resolveAllowedHosts().hosts, host ?? undefined, getSelfHosts())
+         : new Set<string>();
+         const result = validateOrigin(origin, req.headers.host, allowedHosts);
+         if (allowedHosts.has(ALLOW_ANY_HOST)) {
+           console.error('Allowed hosts: * (DNS-rebinding protection DISABLED — ensure DBHub is fronted by your own auth/proxy)');
+         } else {
+           console.error(`Allowed hosts: ${[...allowedHosts].join(', ')} (set --allowed-hosts to serve other hostnames)`);
+         }
--- src/utils/cross-origin.ts
- export function validateOrigin(
-   originHeader: string | undefined,
-   hostHeader: string | undefined
- ): OriginValidation {
-   if (originHeader === undefined) return { ok: true };
-   const trimmedOrigin = originHeader.trim();
-   if (!trimmedOrigin) {
-     return { ok: false, status: 400, message: 'Malformed Origin header' };
-   const trimmedHost = (hostHeader ?? '').trim();
-   if (!trimmedHost || INVALID_HOST_CHARS.test(trimmedHost)) {
-     return { ok: false, status: 400, message: 'Malformed Host header' };
-   let originHostname: string;
-     originHostname = new URL(trimmedOrigin).hostname.toLowerCase();
-     return { ok: false, status: 400, message: 'Malformed Origin header' };
-     return { ok: false, status: 400, message: 'Malformed Host header' };
+ import os from "node:os";
+ const LOOPBACK_HOSTS = ["localhost", "127.0.0.1", "[::1]"];
+ export const ALLOW_ANY_HOST = "*";
+ function normalizeHost(raw: string): string | null {
+   const trimmed = raw.trim();
+   if (!trimmed) return null;
+   if (trimmed === ALLOW_ANY_HOST) return ALLOW_ANY_HOST;
+   if (INVALID_HOST_CHARS.test(trimmed)) return null;
+   try {
```
Removed test lines:
```
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin(undefined, 'localhost:8080')).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('http://localhost:5173', 'localhost:8080')).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('http://127.0.0.1:5173', '127.0.0.1:8080')).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('http://[::1]:5173', '[::1]:8080')).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(
src/utils/__tests__/cross-origin.test.ts: ).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('http://LocalHost:5173', 'localhost:8080')).toEqual({ ok: true });
src/utils/__tests__/cross-origin.test.ts: expect(result).toEqual({
src/utils/__tests__/cross-origin.test.ts: expect(result.ok).toBe(false);
src/utils/__tests__/cross-origin.test.ts: if (!result.ok) expect(result.status).toBe(403);
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('', 'localhost:8080')).toEqual({
src/utils/__tests__/cross-origin.test.ts: expect(validateOrigin('   ', 'localhost:8080')).toEqual({
```
Added test lines:
```
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('localhost')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('127.0.0.1')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('[::1]')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(buildAllowedHosts([], '0.0.0.0').has('0.0.0.0')).toBe(false);
src/utils/__tests__/cross-origin.test.ts: expect(buildAllowedHosts([], '::').has('[::]')).toBe(false);
src/utils/__tests__/cross-origin.test.ts: expect(buildAllowedHosts([], '192.168.1.10').has('192.168.1.10')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('example.com')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('db.internal')).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('evil.com')).toBe(false);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has('trusted.example')).toBe(false);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.has(ALLOW_ANY_HOST)).toBe(true);
src/utils/__tests__/cross-origin.test.ts: expect(hosts.size).toBe(1);
```
Label: N — validateOrigin gained an allow-list argument; the removed asserts are the old signature   [revised with source diff]

## 32. GHSA-75v8-2h7p-7m2m | npm formidable | CWE-338 (crypto / protocol / config)

https://github.com/node-formidable/formidable/commit/37a3e89fca1ed68ec674a539f13aafd62221ddaa

Formidable relies on hexoid to prevent guessing of filenames for untrusted executable content

What the fix changed in the source:
```
--- src/Formidable.js
- const hexoid = require('hexoid');
- const toHexoId = hexoid(25);
-   filter: function () {
-         const name = toHexoId();
-           const originalFilename = typeof part === 'string' ? part : part.originalFilename;
-       }
+ const cuid2 = require('@paralleldrive/cuid2');
+ const CUID2_FINGERPRINT = `${
+   process.env.NODE_ENV
+ }-${os.platform()}-${os.hostname()}-${os.machine()}`;
+ const createId = cuid2.init({
+   length: 25,
+   fingerprint: CUID2_FINGERPRINT.toLowerCase(),
+ });
+   filter() {
+         const name = createId();
+           const originalFilename =
+             typeof part === 'string' ? part : part.originalFilename;
+       };
```
Removed test lines:
```
test/integration/fixtures.test.js: assert.strictEqual(file.originalFilename, expectedPart.originalFilename);
```
Added test lines:
```
test/integration/fixtures.test.js: assert.strictEqual(
```
Label: N — assertion reformatted

## 33. GHSA-p297-fm68-3q8c | npm @angular/common | CWE-200, CWE-524 (information exposure)

https://github.com/angular/angular/commit/e4c416c20a1cb222ce73d29c035452b257380c56

Angular: Information Leak via `HttpTransferCache` Bypass When Using `withRequestsMadeViaParent`

What the fix changed in the source:
```
--- packages/common/http/src/interceptor.ts
-         new Set([
-           ...this.injector.get(HTTP_INTERCEPTOR_FNS),
-           ...this.injector.get(HTTP_ROOT_INTERCEPTOR_FNS, []),
-         ]),
+       const parentHandler = this.injector.get(HttpHandler, null, {skipSelf: true});
+       const isDelegating = parentHandler !== null && this.backend === parentHandler;
+       const rootInterceptorFns = this.injector.get(
+         HTTP_ROOT_INTERCEPTOR_FNS,
+         [],
+         isDelegating ? {self: true} : undefined,
+       );
+         new Set([...this.injector.get(HTTP_INTERCEPTOR_FNS), ...rootInterceptorFns]),
--- packages/common/http/src/provider.ts
-         ngDevMode
-           ? `Configuration error: found both withXsrfConfiguration() and withNoXsrfProtection() in the same call to provideHttpClient(), which is a contradiction.`
-           : '',
+         `Configuration error: found both withXsrfConfiguration() and withNoXsrfProtection() in the same call to provideHttpClient(), which is a contradiction.`,
+       );
+     }
+     if (
+       featureKinds.has(HttpFeatureKind.RequestsMadeViaParent) &&
+       featureKinds.has(HttpFeatureKind.Fetch)
+     ) {
+       throw new Error(
+         `Configuration error: withRequestsMadeViaParent() cannot be combined with withFetch() in the same call to provideHttpClient().`,
```
Removed test lines:
```
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,parent');
```
Added test lines:
```
packages/common/http/test/provider_spec.ts: expect(() => provideHttpClient(withRequestsMadeViaParent(), withFetch())).toThrowError(
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,root');
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,parent,root');
packages/common/http/test/provider_spec.ts: expect(order).toEqual(['child:request', 'parent:request', 'root:request']);
packages/common/http/test/provider_spec.ts: expect(order).toEqual([
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,parent');
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,root');
packages/common/http/test/provider_spec.ts: expect(req.request.headers.get('X-Tag')).toEqual('child,root');
packages/common/http/test/transfer_cache_spec.ts: expect(privateRequest.request.headers.get('Authorization')).toBe('Bearer server-token');
packages/common/http/test/transfer_cache_spec.ts: expect(privateRequest.request.headers.get('X-Trace-Id')).toBe('feature-request');
packages/common/http/test/transfer_cache_spec.ts: expect(privateResponse).toEqual({internalSecret: 'server-only'});
packages/common/http/test/transfer_cache_spec.ts: expect(JSON.parse(transferState.toJson())).toEqual({});
```
Label: Y — fix applies root interceptors when delegating; old test asserted they were skipped (the cache bypass)   [revised with source diff]

## 34. GHSA-vh95-rmgr-6w4m | npm minimist | CWE-1321 (input validation / injection)

https://github.com/minimistjs/minimist/commit/38a4d1caead72ef99e824bb420a2528eec03d9ab

Prototype Pollution in minimist

What the fix changed in the source:
```
--- index.js
-         keys.slice(0,-1).forEach(function (key) {
-             if (o[key] === {}.__proto__) o[key] = {};
-         });
+         for (var i = 0; i < keys.length-1; i++) {
+             var key = keys[i];
+             if (key === '__proto__') return;
+             if (o[key] === Object.prototype || o[key] === Number.prototype
+                 || o[key] === String.prototype) o[key] = {};
+             if (o[key] === Array.prototype) o[key] = [];
+         }
+         if (key === '__proto__') return;
+         if (o === Object.prototype || o === Number.prototype
+             || o === String.prototype) o = {};
+         if (o === Array.prototype) o = [];
```
Removed test lines:
```
test/proto.js: t.equal(argv.__proto__.x, 123);
test/proto.js: t.equal(argv.x.__proto__.z, 789);
```
Added test lines:
```
test/proto.js: t.equal(argv.__proto__.x, undefined);
test/proto.js: t.equal(argv.x.__proto__.z, undefined);
```
Label: Y — old test asserted argv.__proto__.x == 123, i.e. it asserted the prototype pollution itself

## 35. GHSA-jfv4-h8mc-jcp8 | npm openclaw | CWE-283 (other / unspecified)

https://github.com/openclaw/openclaw/commit/eb60e2e1b213740c3c587a7ba4dbf10da620ca66

OpenClaw: Process Safety - Unvalidated PID Kill via SIGKILL in Process Cleanup

What the fix changed in the source:
```
--- src/agents/cli-runner/helpers.ts
-     const { stdout } = await runExec("ps", ["-axww", "-o", "pid=,ppid=,command="]);
-     const patternRegex = new RegExp(pattern);
-       await runExec("kill", ["-9", ...toKill.map((pid) => String(pid))]);
-     const { stdout } = await runExec("ps", ["-axww", "-o", "pid=,ppid=,stat=,command="]);
+ function buildLooseArgOrderRegex(tokens: string[]): RegExp {
+   const [head, ...rest] = tokens.map((t) => String(t ?? "").trim()).filter(Boolean);
+   if (!head) {
+     return /$^/;
+   }
+   const headEscaped = escapeRegExp(head);
+   const headFragment = `(?:^|\\s)(?:${headEscaped}|\\S+\\/${headEscaped})(?=\\s|$)`;
+   const restFragments = rest.map((t) => `(?:^|\\s)${escapeRegExp(t)}(?=\\s|$)`);
+   return new RegExp([headFragment, ...restFragments].join(".*"));
+ }
+ async function psWithFallback(argsA: string[], argsB: string[]): Promise<string> {
+   try {
+     const { stdout } = await runExec("ps", argsA);
+     return stdout;
+   } catch {
+   }
+   const { stdout } = await runExec("ps", argsB);
+   return stdout;
+ }
+     const stdout = await psWithFallback(
+       ["-axww", "-o", "pid=,ppid=,command="],
+       ["-ax", "-o", "pid=,ppid=,command="],
+     );
+     const patternRegex = buildLooseArgOrderRegex([commandToken, ...resumeTokens]);
+       const pidArgs = toKill.map((pid) => String(pid));
```
Removed test lines:
```
src/agents/cli-runner.e2e.test.ts: expect(runExecMock).toHaveBeenCalledTimes(3);
src/agents/cli-runner.e2e.test.ts: expect(killArgs[0]).toBe("-9");
src/agents/cli-runner.e2e.test.ts: expect(killArgs[1]).toBe(String(selfPid + 1));
src/agents/cli-runner.e2e.test.ts: expect(killArgs).toHaveLength(2); // only -9 + one PID
src/agents/cli-runner.e2e.test.ts: expect(runExecMock).toHaveBeenCalledTimes(2);
```
Added test lines:
```
src/agents/cli-runner.e2e.test.ts: expect(runExecMock).toHaveBeenCalledTimes(4);
src/agents/cli-runner.e2e.test.ts: expect(termCall[0]).toBe("kill");
src/agents/cli-runner.e2e.test.ts: expect(termArgs).toEqual(["-TERM", String(selfPid + 1)]);
src/agents/cli-runner.e2e.test.ts: expect(killArgs).toEqual(["-9", String(selfPid + 1)]);
src/agents/cli-runner.e2e.test.ts: expect(runExecMock).toHaveBeenCalledTimes(3);
src/agents/cli-runner.e2e.test.ts: expect(termCall[0]).toBe("kill");
src/agents/cli-runner.e2e.test.ts: expect(termCall[1]).toEqual(["-TERM", String(selfPid + 1)]);
```
Label: N — the fix tightens PID matching; the asserted SIGKILL call itself still happens   [revised with source diff]

## 36. GHSA-mh99-v99m-4gvg | npm brace-expansion | CWE-400, CWE-770 (resource / DoS / memory)

https://github.com/juliangruber/brace-expansion/commit/d13ff455a58b0d56704f0111e3c2a0b16ceb06eb

brace-expansion: DoS via unbounded expansion length causing an out-of-memory process crash

What the fix changed in the source:
```
--- index.js
-   var max = options.max == null ? Infinity : options.max;
-   return expand(escapeBraces(str), max, true).map(unescapeBraces);
- function expand(str, max, isTop) {
-   var expansions = [];
-     if (!m) return [str]
-     if (/\$$/.test(m.pre)) {
-       const post =
-         m.post.length ? expand(m.post, max, false) : ['']
-       for (let k = 0; k < post.length && k < max; k++) {
-         const expansion = pre + '{' + m.body + '}' + post[k]
-         expansions.push(expansion)
-       }
-       return expansions
-       return [str];
-     const post =
+ var EXPANSION_MAX = 100000
+ var EXPANSION_MAX_LENGTH = 4000000
+   var max = options.max == null ? EXPANSION_MAX : options.max;
+   var maxLength = options.maxLength == null ? EXPANSION_MAX_LENGTH : options.maxLength;
+   return expand(escapeBraces(str), max, maxLength, true).map(unescapeBraces);
+ function combine(
+   acc,
+   pre,
+   values,
+   max,
+   maxLength,
+   dropEmpties
+ ) {
+   var out = []
+   var length = 0
+   for (var a = 0; a < acc.length; a++) {
+     for (var v = 0; v < values.length; v++) {
+       if (out.length >= max) return out
+       var expansion = acc[a] + pre + values[v]
+       if (dropEmpties && !expansion) continue
+       if (length + expansion.length > maxLength) return out
+       out.push(expansion)
+       length += expansion.length
+     }
+   }
```
Removed test lines:
```
test/sequence.js: t.equal(expand(large).length, 161051, 'default is unbounded');
test/sequence.js: t.equal(expand(large).length, 10000, 'default is unbounded');
```
Added test lines:
```
test/sequence.js: t.equal(expand(large).length, 100000, 'default max caps expansion');
test/sequence.js: t.equal(expand(large).length, 10000, 'expansions under the default max are untouched');
test/sequence.js: t.equal(expand('{1..1000000}').length, 100000, 'default max caps expansion');
```
Label: Y — old test asserted expansion length 161051 with the message 'default is unbounded', the DoS behaviour

## 37. GHSA-9c4q-hq6p-c237 | Go github.com/minio/minio | CWE-287, CWE-306 (authn / authz / session)

https://github.com/minio/minio/commit/76913a9fd5c6e5c2dbd4e8c7faf56ed9e9e24091

MinIO has an Unauthenticated Object Write via Missing Signature Verification in Unsigned-Trailer Uploads

What the fix changed in the source:
```
--- cmd/api-errors.go
+ 	"github.com/minio/minio/internal/ioutil"
+ 	ErrExcessData
+ 	ErrExcessData: {
+ 		Code:           "ExcessData",
+ 		Description:    "More data provided than indicated content length",
+ 		HTTPStatusCode: http.StatusBadRequest,
+ 	},
+ 	case ioutil.ErrOverread:
+ 		apiErr = ErrExcessData
--- cmd/apierrorcode_string.go
- 	_ = x[ErrInvalidEncryptionMethod-123]
- 	_ = x[ErrInvalidEncryptionKeyID-124]
- 	_ = x[ErrInsecureSSECustomerRequest-125]
- 	_ = x[ErrSSEMultipartEncrypted-126]
- 	_ = x[ErrSSEEncryptedObject-127]
- 	_ = x[ErrInvalidEncryptionParameters-128]
- 	_ = x[ErrInvalidEncryptionParametersSSEC-129]
- 	_ = x[ErrInvalidSSECustomerAlgorithm-130]
- 	_ = x[ErrInvalidSSECustomerKey-131]
- 	_ = x[ErrMissingSSECustomerKey-132]
- 	_ = x[ErrMissingSSECustomerKeyMD5-133]
- 	_ = x[ErrSSECustomerKeyMD5Mismatch-134]
- 	_ = x[ErrInvalidSSECustomerParameters-135]
- 	_ = x[ErrIncompatibleEncryptionMethod-136]
- 	_ = x[ErrKMSNotConfigured-137]
+ 	_ = x[ErrExcessData-123]
+ 	_ = x[ErrInvalidEncryptionMethod-124]
+ 	_ = x[ErrInvalidEncryptionKeyID-125]
+ 	_ = x[ErrInsecureSSECustomerRequest-126]
+ 	_ = x[ErrSSEMultipartEncrypted-127]
+ 	_ = x[ErrSSEEncryptedObject-128]
+ 	_ = x[ErrInvalidEncryptionParameters-129]
+ 	_ = x[ErrInvalidEncryptionParametersSSEC-130]
+ 	_ = x[ErrInvalidSSECustomerAlgorithm-131]
+ 	_ = x[ErrInvalidSSECustomerKey-132]
+ 	_ = x[ErrMissingSSECustomerKey-133]
+ 	_ = x[ErrMissingSSECustomerKeyMD5-134]
+ 	_ = x[ErrSSECustomerKeyMD5Mismatch-135]
+ 	_ = x[ErrInvalidSSECustomerParameters-136]
+ 	_ = x[ErrIncompatibleEncryptionMethod-137]
+ 	_ = x[ErrKMSNotConfigured-138]
+ 	_ = x[ErrKMSKeyNotFoundException-139]
+ 	_ = x[ErrKMSDefaultKeyAlreadyConfigured-140]
+ 	_ = x[ErrNoAccessKey-141]
+ 	_ = x[ErrInvalidToken-142]
+ 	_ = x[ErrEventNotification-143]
+ 	_ = x[ErrARNNotification-144]
+ 	_ = x[ErrRegionNotification-145]
+ 	_ = x[ErrOverlappingFilterNotification-146]
+ 	_ = x[ErrFilterNameInvalid-147]
--- cmd/auth-handler.go
- func getRequestAuthType(r *http.Request) authType {
- 	authTypeAnonymous:       {},
- 	authTypePresigned:       {},
- 	authTypePresignedV2:     {},
- 	authTypeSigned:          {},
- 	authTypeSignedV2:        {},
- 	authTypePostPolicy:      {},
- 	authTypeStreamingSigned: {},
```
Removed test lines:
```
cmd/object-api-multipart_test.go: expectedError: hash.BadDigest{ExpectedMD5: "900150983cd24fb0d6963f7d28e17f73", CalculatedMD5: "900150983cd24fb0d6963f7d28e17f72"},
cmd/object-api-putobject_test.go: expectedError: hash.BadDigest{ExpectedMD5: "900150983cd24fb0d6963f7d28e17f73", CalculatedMD5: "900150983cd24fb0d6963f7d28e17f72"},
cmd/object-api-putobject_test.go: 26: {bucketName: bucket, objName: object, inputData: data, intputDataSize: int64(len(data) - 1), expectedMd5: getMD5Hash(data[:len(data)-1])},
cmd/object-api-putobject_test.go: 28: {bucketName: bucket, objName: object, inputData: fiveMBBytes, expectedMd5: getMD5Hash(fiveMBBytes)},
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to pass, but failed with: error %s.", i+1, instanceType, actualErr.Error())
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to fail with error \"%s\", but passed instead.", i+1, instanceType, testCase.expectedError.Error())
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to fail with error \"%v\", but instead failed with error \"%v\" instead.", i+1, instanceType, testCase.expectedError, actualErr)
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Calculated Md5 different from the actual one %s.", i+1, instanceType, objInfo.ETag)
cmd/object-handlers_test.go: expectedRespStatus: http.StatusBadRequest,
```
Added test lines:
```
cmd/object-api-multipart_test.go: expectedError: ioutil.ErrOverread,
cmd/object-api-putobject_test.go: expectedError: ioutil.ErrOverread,
cmd/object-api-putobject_test.go: 26: {bucketName: bucket, objName: object, inputData: data, intputDataSize: int64(len(data) - 1), expectedMd5: getMD5Hash(data[:len(data)-1]), expectedError: ioutil.ErrOverread},
cmd/object-api-putobject_test.go: 28: {bucketName: bucket, objName: object, inputData: fiveMBBytes, expectedMd5: getMD5Hash(fiveMBBytes), expectedError: ioutil.ErrOverread},
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to pass, but failed with: error %s.", i, instanceType, actualErr.Error())
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to fail with error \"%s\", but passed instead.", i, instanceType, testCase.expectedError.Error())
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Expected to fail with error \"%v\", but instead failed with error \"%v\" instead.", i, instanceType, testCase.expectedError, actualErr)
cmd/object-api-putobject_test.go: t.Errorf("Test %d: %s: Calculated Md5 different from the actual one %s.", i, instanceType, objInfo.ETag)
cmd/object-handlers_test.go: expectedRespStatus: http.StatusForbidden,
internal/hash/reader_test.go: if testCase.err == nil {
internal/hash/reader_test.go: t.Errorf("Test %q; got unexpected error: %v", testCase.desc, err)
```
Label: ? — status 400 to 403 and BadDigest to Overread; mixed effects   [revised with source diff]

## 38. GHSA-m5m3-46gj-wch8 | Go github.com/sylabs/sif/v2 | CWE-327, CWE-347 (crypto / protocol / config)

https://github.com/sylabs/sif/commit/07fb86029a12e3210f6131e065570124605daeaa

SIF's Digital Signature Hash Algorithms Not Validated

What the fix changed in the source:
```
--- pkg/integrity/clearsign.go
- 	e, err := openpgp.CheckDetachedSignature(kr, bytes.NewReader(b.Bytes), b.ArmoredSignature.Body, nil)
+ 	"crypto"
+ var supportedPGPAlgorithms = []crypto.Hash{
+ 	crypto.SHA224,
+ 	crypto.SHA256,
+ 	crypto.SHA384,
+ 	crypto.SHA512,
+ }
+ func hashAlgorithmSupported(h crypto.Hash) bool {
+ 	for _, alg := range supportedPGPAlgorithms {
+ 		if alg == h {
+ 			return true
+ 		}
+ 	}
+ 	return false
+ }
+ 	if !hashAlgorithmSupported(config.Hash()) {
+ 		return errHashUnsupported
+ 	}
+ 	e, err := openpgp.CheckDetachedSignatureAndHash(
+ 		kr,
+ 		bytes.NewReader(b.Bytes),
+ 		b.ArmoredSignature.Body,
+ 		supportedPGPAlgorithms,
+ 		nil,
+ 	)
--- pkg/integrity/digest.go
- var supportedAlgorithms = map[crypto.Hash]string{
- 	crypto.SHA1:   "sha1",
- 	crypto.SHA224: "sha224",
- 	crypto.SHA256: "sha256",
- 	crypto.SHA384: "sha384",
- 	crypto.SHA512: "sha512",
- 	if _, ok := supportedAlgorithms[h]; !ok {
- 	n, ok := supportedAlgorithms[d.hash]
- 	for h, n := range supportedAlgorithms {
+ var supportedDigestAlgorithms = map[crypto.Hash]string{
+ 	crypto.SHA224:     "sha224",
+ 	crypto.SHA256:     "sha256",
+ 	crypto.SHA384:     "sha384",
+ 	crypto.SHA512:     "sha512",
+ 	crypto.SHA512_224: "sha512_224",
+ 	crypto.SHA512_256: "sha512_256",
+ 	if _, ok := supportedDigestAlgorithms[h]; !ok {
+ 	n, ok := supportedDigestAlgorithms[d.hash]
+ 	for h, n := range supportedDigestAlgorithms {
```
Removed test lines:
```
pkg/integrity/clearsign_test.go: {name: "SHA1", hash: crypto.SHA1, el: openpgp.EntityList{e}, output: &testType{}, wantEntity: e},
pkg/integrity/digest_test.go: wantHash:  crypto.SHA1,
pkg/integrity/digest_test.go: wantValue: "597f6a540010f94c15d71806a99a2c8710e747bd",
pkg/integrity/digest_test.go: wantHash:  crypto.SHA1,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA1,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA1,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA1,
pkg/integrity/metadata_test.go: {name: "HashUnsupported", header: bytes.NewReader(b), hash: crypto.MD5, wantErr: errHashUnsupported},
pkg/integrity/metadata_test.go: {name: "HashUnsupported", descr: bytes.NewReader(rid0), hash: crypto.MD5, wantErr: errHashUnsupported},
pkg/integrity/metadata_test.go: {name: "HashUnsupported", hash: crypto.MD5, wantErr: errHashUnsupported},
pkg/integrity/metadata_test.go: {name: "MinimumIDInvalid", minID: 2, ods: []sif.Descriptor{od1}, hash: crypto.SHA1, wantErr: errMinimumIDInvalid},
```
Added test lines:
```
pkg/integrity/clearsign_test.go: {name: "SHA1", key: e.PrivateKey, hash: crypto.SHA1, wantErr: true},
pkg/integrity/clearsign_test.go: {name: "SHA1", hash: crypto.SHA1, el: openpgp.EntityList{e}, wantErr: pgperrors.StructuralError("hash algorithm mismatch with cleartext message headers")}, //nolint:lll
pkg/integrity/clearsign_test.go: if err := json.NewEncoder(plaintext).Encode(testValue); err != nil {
pkg/integrity/clearsign_test.go: t.Fatal(err)
pkg/integrity/digest_test.go: wantErr: errHashUnsupported,
pkg/integrity/digest_test.go: wantErr: errHashUnsupported,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA224,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA256,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA384,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA512,
pkg/integrity/digest_test.go: wantHash:  crypto.SHA512_224,
pkg/integrity/digest_test.go: wantValue: "06001bf08dfb17d2b54925116823be230e98b5c6c278303bc4909a8c",
```
Label: Y — old tests expected SHA1 signatures/digests to be accepted; now rejected

## 39. GHSA-46m5-8hpj-p5p5 | Go github.com/grafana/grafana | CWE-200 (information exposure)

https://github.com/grafana/grafana/commit/910eb1dd9e618014c6b1d2a99a431b99d4268c05

Grafana's insecure DingDing Alert integration exposes sensitive information

What the fix changed in the source:
```
--- pkg/services/ngalert/notifier/alertmanager.go
- 		Receivers:         PostableApiAlertingConfigToApiReceivers(cfg.AlertmanagerConfig),
+ 	decryptFn            alertingNotify.GetDecryptedValueFn
+ 		decryptFn:            decryptFn,
+ 	receivers := PostableApiAlertingConfigToApiReceivers(cfg.AlertmanagerConfig)
+ 	for _, recv := range receivers {
+ 		err = patchNewSecureFields(ctx, recv, alertingNotify.DecodeSecretsFromBase64, am.decryptFn)
+ 		if err != nil {
+ 			return false, err
+ 		}
+ 	}
+ 		Receivers:         receivers,
+ func patchNewSecureFields(ctx context.Context, api *alertingNotify.APIReceiver, decode alertingNotify.DecodeSecretsFn, decrypt alertingNotify.GetDecryptedValueFn) error {
+ 	for _, integration := range api.Integrations {
+ 		switch integration.Type {
+ 		case "dingding":
+ 			err := patchSettingsFromSecureSettings(ctx, integration, "url", decode, decrypt)
+ 			if err != nil {
+ 				return err
+ 			}
+ 		}
+ 	}
+ 	return nil
+ }
+ func patchSettingsFromSecureSettings(ctx context.Context, integration *alertingNotify.GrafanaIntegrationConfig, key string, decode alertingNotify.DecodeSecretsFn, decrypt alertingNotify.GetDecrypted
+ 	if _, ok := integration.SecureSettings[key]; !ok {
+ 		return nil
--- pkg/services/ngalert/notifier/channels_config/available_channels.go
+ 					Secure:       true,
--- pkg/services/ngalert/notifier/testreceivers.go
- 		receivers = append(receivers, &alertingNotify.APIReceiver{
- 		})
+ 		recv := &alertingNotify.APIReceiver{
+ 		}
+ 		err := patchNewSecureFields(ctx, recv, alertingNotify.DecodeSecretsFromBase64, am.decryptFn)
+ 		if err != nil {
+ 			return nil, 0, err
+ 		}
+ 		receivers = append(receivers, recv)
```
Removed test lines:
```
pkg/services/ngalert/notifier/channels_config/available_channels_test.go: {receiverType: "dingding", expectedSecretFields: []string{}},
```
Added test lines:
```
pkg/services/ngalert/notifier/channels_config/available_channels_test.go: {receiverType: "dingding", expectedSecretFields: []string{"url"}},
```
Label: Y — old test asserted DingDing url is not a secret field, i.e. the exposure

## 40. GHSA-j453-hm5x-c46w | Go github.com/labstack/echo/v4 | CWE-22 (input validation / injection)

https://github.com/labstack/echo/commit/4422e3b66b9fd498ed1ae1d0242d660d0ed3faaa

Echo vulnerable to directory traversal

What the fix changed in the source:
```
--- echo.go
- 	"path"
- 		name := filepath.Join(root, path.Clean("/"+p)) // "/"+ for security
+ 		name := filepath.Join(root, filepath.Clean("/"+p)) // "/"+ for security
--- middleware/static.go
- 			name := filepath.Join(config.Root, path.Clean("/"+p)) // "/"+ for security
+ 			name := filepath.Join(config.Root, filepath.Clean("/"+p)) // "/"+ for security
```
Removed test lines:
```
echo_test.go: assert := assert.New(t)
echo_test.go: assert.Equal(http.StatusOK, c)
echo_test.go: assert.NotEmpty(b)
echo_test.go: assert.Equal(http.StatusNotFound, c)
echo_test.go: assert.Equal(http.StatusNotFound, c)
echo_test.go: assert.Equal(http.StatusMovedPermanently, rec.Code)
echo_test.go: assert.Equal("/folder/", rec.HeaderMap["Location"][0])
echo_test.go: assert.Equal(http.StatusOK, c)
echo_test.go: assert.Equal(true, strings.HasPrefix(r, "<!doctype html>"))
echo_test.go: assert.Equal(http.StatusOK, c)
echo_test.go: assert.Equal(true, strings.HasPrefix(r, "<!doctype html>"))
```
Added test lines:
```
echo_test.go: expectStatus:         http.StatusOK,
echo_test.go: expectBodyStartsWith: string([]byte{0x89, 0x50, 0x4e, 0x47}),
echo_test.go: expectStatus:         http.StatusNotFound,
echo_test.go: expectBodyStartsWith: "{\"message\":\"Not Found\"}\n",
echo_test.go: expectStatus:         http.StatusNotFound,
echo_test.go: expectBodyStartsWith: "{\"message\":\"Not Found\"}\n",
echo_test.go: expectStatus:         http.StatusMovedPermanently,
echo_test.go: expectHeaderLocation: "/folder/",
echo_test.go: expectBodyStartsWith: "",
echo_test.go: expectStatus:         http.StatusOK,
echo_test.go: expectBodyStartsWith: "<!doctype html>",
echo_test.go: expectStatus:         http.StatusOK,
```
Label: N — same expectations moved to a table

## 41. GHSA-xwgj-vpm9-q2rq | Go github.com/juju/juju |  (other / unspecified)

https://github.com/juju/juju/commit/43f0fc59790d220a457d4d305f484f62be556d3b

Vulnerable juju introspection abstract UNIX domain socket

What the fix changed in the source:
```
--- agent/addons/addons.go
- 	"github.com/juju/names/v4"
- func DefaultIntrospectionSocketName(entityTag names.Tag) string {
- 	return "jujud-" + entityTag.String()
- }
- 	AgentTag           names.Tag
- 	NewSocketName func(names.Tag) string
- 	WorkerFunc    func(config introspection.Config) (worker.Worker, error)
- 	socketName := cfg.NewSocketName(cfg.AgentTag)
+ 	"path"
+ const IntrospectionSocketName = "introspection.socket"
+ 	AgentDir           string
+ 	WorkerFunc func(config introspection.Config) (worker.Worker, error)
+ 	socketName := path.Join(cfg.AgentDir, IntrospectionSocketName)
--- cmd/containeragent/main_nix.go
- 			return cmd.Main(introspect.New(nil), ctx, args[1:])
+ 			return cmd.Main(introspect.New(), ctx, args[1:])
--- cmd/containeragent/unit/agent.go
- 		AgentTag:           c.CurrentConfig().Tag(),
- 		NewSocketName:      addons.DefaultIntrospectionSocketName,
+ 		AgentDir:           agentConfig.Dir(),
--- cmd/jujud/agent/caasoperator.go
- 		AgentTag:           op.CurrentConfig().Tag(),
- 		NewSocketName:      addons.DefaultIntrospectionSocketName,
+ 		AgentDir:           agentConfig.Dir(),
--- cmd/jujud/agent/machine.go
- 	newIntrospectionSocketName func(names.Tag) string,
- 			newIntrospectionSocketName,
- 	newIntrospectionSocketName func(names.Tag) string,
- 		newIntrospectionSocketName:  newIntrospectionSocketName,
- 		controllerMetricsSink := metrics.ForModel(a.CurrentConfig().Model())
- 			AgentTag:           a.CurrentConfig().Tag(),
- 			NewSocketName:      a.newIntrospectionSocketName,
+ 		agentConfig := a.CurrentConfig()
+ 		controllerMetricsSink := metrics.ForModel(agentConfig.Model())
+ 			AgentDir:           agentConfig.Dir(),
--- cmd/jujud/introspect/introspect.go
- 	IntrospectionSocketName func(names.Tag) string
- func New(sockNameGetter func(names.Tag) string) cmd.Command {
- 	return &IntrospectCommand{IntrospectionSocketName: sockNameGetter}
- 	getSocketName := c.IntrospectionSocketName
- 	if getSocketName == nil {
- 		getSocketName = addons.DefaultIntrospectionSocketName
- 	}
- 	socketName := "@" + getSocketName(tag)
+ 	"path"
+ 	"github.com/juju/juju/agent"
+ func New() cmd.Command {
+ 	return &IntrospectCommand{}
+ 	socketName := path.Join(agent.Dir(c.dataDir, tag), addons.IntrospectionSocketName)
--- cmd/jujud/main.go
- 	"github.com/juju/juju/agent/addons"
- 		addons.DefaultIntrospectionSocketName,
--- state/backups/files.go
- 	SSHDir := filepath.Join(rootDir, sshDir)
- 	if _, err := os.Stat(SSHDir); err != nil {
- 		logger.Errorf("skipping missing dir %q", SSHDir)
- 		backupFiles = append(backupFiles, filepath.Join(SSHDir, authKeysFile))
- 	return backupFiles, nil
+ 	"fmt"
```
Removed test lines:
```
state/backups/files_test.go: expected = append(expected, filepath.Join(s.root, "/home/ubuntu/.ssh/authorized_keys"))
```
Added test lines:
```
(none)
```
Label: N — socket path change; the backup-file expectation is unrelated   [revised with source diff]

## 42. GHSA-2mj3-6grc-px38 | Go github.com/elastic/beats/v7 | CWE-120, CWE-1284 (resource / DoS / memory)

https://github.com/elastic/beats/commit/2f971a057eea68e057b47829950cd8c26805df30

Filebeat Beats has Buffer Overflow via Malformed Syslog Message or Malicious Tokenizer Pattern in Dissect Configuration

What the fix changed in the source:
```
--- libbeat/processors/dissect/const.go
+ 	errInvalidFieldName          = errors.New("invalid field name")
--- libbeat/processors/dissect/field.go
- 	key, dataType, ordinal, length, greedy := extractKeyParts(rawKey)
- func extractKeyParts(rawKey string) (key string, dataType string, ordinal int, length int, greedy bool) {
- 	return m[0][1], dataType, ordinal, length, greedy
+ 	key, dataType, ordinal, length, greedy, err := extractKeyParts(rawKey)
+ 	if err != nil {
+ 		return nil, err
+ 	}
+ func extractKeyParts(rawKey string) (key string, dataType string, ordinal int, length int, greedy bool, err error) {
+ 	if len(m) == 0 {
+ 		return "", "", 0, 0, false, errInvalidFieldName
+ 	}
+ 	return m[0][1], dataType, ordinal, length, greedy, nil
```
Removed test lines:
```
libbeat/processors/dissect/dissect_test.go: if !assert.NoError(t, err) {
```
Added test lines:
```
libbeat/processors/dissect/dissect_test.go: if !assert.NoError(t, err) {
```
Label: N — identical line re-added

## 43. GHSA-2vjq-hg5w-5gm7 | PyPI octoprint | CWE-290 (authn / authz / session)

https://github.com/OctoPrint/OctoPrint/commit/5afbec8d23508edc25b0f1bdef1620580136add4

OctoPrint has an Authentication Bypass via X-Forwarded-For Header when autologinLocal is enabled

What the fix changed in the source:
```
--- src/octoprint/schema/config/server.py
-     trustedDownstream: List[str] = []
-     trustedDownstream: List[str] = ["127.0.0.1"]
+     trustedDownstream: List[str] = ["127.0.0.1"]
+     trustedDownstream: List[str] = ["127.0.0.1", "::1"]
--- src/octoprint/server/__init__.py
+         util.tornado.fix_tornado_xheader_handling()
--- src/octoprint/server/util/flask.py
-     forwardedFor = request.headers.get("X-Forwarded-For", None)
-     if forwardedFor is not None:
-         return forwardedFor.split(",")[0]
-     remote_address = get_remote_address(flask.request)
- from typing import Any, Union
+ @deprecated(
+     "get_remote_address is no longer required and deprecated, you can just use flask.request.remote_addr instead",
+     since="1.10.0",
+ )
+     remote_address = flask.request.remote_addr
+ from typing import Any, Dict, List, Union
+ from pydantic import BaseModel
+ class ReverseProxyInfo(BaseModel):
+     client_ip: str
+     server_protocol: str
+     server_name: str
+     server_port: int
+     server_path: str
+     cookie_suffix: str
+     trusted_proxies: List[str] = []
+     headers: Dict[str, str] = {}
+ def get_reverse_proxy_info():
+     headers = {}
+     for header in sorted(
+         (
+             "X-Forwarded-For",
+             "X-Forwarded-Protocol",
+             "X-Scheme",
+             "X-Forwarded-Host",
+             "X-Forwarded-Port",
--- src/octoprint/server/util/sockjs.py
-             lambda user, payload: payload
-             if user.has_permission(Permissions.ADMIN)
-             else {}
-             lambda user, payload: payload
-             if user.has_permission(Permissions.ADMIN)
-             else {}
-         "plugin": lambda payload: []
-         if payload.get("plugin") in ("backup", "softwareupdate")
-         and settings().getBoolean(["server", "firstRun"])
-         else [Permissions.STATUS],
-         forwarded_for = info.headers.get("X-Forwarded-For")
-         if forwarded_for is not None:
-             return forwarded_for.split(",")[0]
-         return info.ip
+             lambda user, payload: (
+                 payload if user.has_permission(Permissions.ADMIN) else {}
+             )
+             lambda user, payload: (
+                 payload if user.has_permission(Permissions.ADMIN) else {}
+             )
+         "plugin": lambda payload: (
```
Removed test lines:
```
tests/util/test_net.py: self.assertEqual(expected, actual)
tests/util/test_net.py: self.assertEqual(expected, actual)
tests/util/test_net.py: self.assertEqual(expected, actual)
```
Added test lines:
```
tests/util/test_net.py: assert (
tests/util/test_net.py: == expected
tests/util/test_net.py: assert octoprint.util.net.strip_interface_tag(address) == expected
tests/util/test_net.py: assert octoprint.util.net.unmap_v4_as_v6(address) == expected
tests/util/test_net.py: assert (
tests/util/test_net.py: == expected
```
Label: N — assert style refactor

## 44. GHSA-4277-m35q-7c9w | PyPI salt | CWE-340 (crypto / protocol / config)

https://github.com/saltstack/salt/commit/286d55eb5a6e6bf9428405bdf5632b419bdf8444

Salt preflight script could be attacker controlled

What the fix changed in the source:
```
(not available)
```
Removed test lines:
```
tests/integration/ssh/test_pre_flight.py: assert self.run_function("test.ping", roster_file=self.roster)
tests/integration/ssh/test_pre_flight.py: assert os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert not os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert self.run_function(
tests/integration/ssh/test_pre_flight.py: assert os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert not os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert self.run_function(
tests/integration/ssh/test_pre_flight.py: assert os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert not os.path.exists(self.test_script)
tests/integration/ssh/test_pre_flight.py: assert not os.path.isfile(injected_file)
tests/integration/ssh/test_pre_flight.py: assert self.run_function(
tests/integration/ssh/test_pre_flight.py: assert not os.path.isfile(
```
Added test lines:
```
tests/pytests/integration/ssh/test_pre_flight.py: assert ret.returncode == 0
tests/pytests/integration/ssh/test_pre_flight.py: assert pathlib.Path(_create_roster["test_script"]).exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert pathlib.Path(_create_roster["test_script"]).exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert salt_ssh_cli.run("test.ping").returncode == 0
tests/pytests/integration/ssh/test_pre_flight.py: assert not pathlib.Path(_create_roster["test_script"]).exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert ret.returncode == 0
tests/pytests/integration/ssh/test_pre_flight.py: assert pathlib.Path(_create_roster["test_script"]).exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert ret.returncode == 0
tests/pytests/integration/ssh/test_pre_flight.py: assert test_script_1.exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert test_script_2.exists()
tests/pytests/integration/ssh/test_pre_flight.py: assert ret.returncode == 0
tests/pytests/integration/ssh/test_pre_flight.py: assert not test_script_1.exists()
```
Label: N — tests migrated to pytest

## 45. GHSA-4qqq-9vqf-3h3f | PyPI scrapy | CWE-200 (information exposure)

https://github.com/scrapy/scrapy/commit/1d0502f25bbe55a22899af915623fda1aaeb9dd8

Scrapy leaks the authorization header on same-domain but cross-origin redirects

What the fix changed in the source:
```
--- scrapy/downloadermiddlewares/redirect.py
-         source_request_netloc = urlparse_cached(source_request).netloc
-         redirect_request_netloc = urlparse_cached(redirect_request).netloc
-         if source_request_netloc != redirect_request_netloc:
-         if source_scheme != redirect_scheme or source_host != redirect_host:
-         if redirect_scheme != "https" or source_host != redirect_host:
-             if has_cookie_header:
-                 del redirect_request.headers["Cookie"]
-         if (
-             if has_authorization_header:
-                 del redirect_request.headers["Authorization"]
+         default_ports = {"http": 80, "https": 443}
+         parsed_source_request = urlparse_cached(source_request)
+         source_scheme, source_host, source_port = (
+             parsed_source_request.scheme,
+             parsed_source_request.hostname,
+             parsed_source_request.port
+             or default_ports.get(parsed_source_request.scheme),
+         )
+         parsed_redirect_request = urlparse_cached(redirect_request)
+         redirect_scheme, redirect_host, redirect_port = (
+             parsed_redirect_request.scheme,
+             parsed_redirect_request.hostname,
+             parsed_redirect_request.port
+             or default_ports.get(parsed_redirect_request.scheme),
+         )
+         if source_scheme != redirect_scheme or source_host != redirect_host:
+         if (
+             source_scheme != redirect_scheme
+             or source_host != redirect_host
+             or source_port != redirect_port
+         ):
+         if redirect_scheme != "https" or source_host != redirect_host:
+         if has_cookie_header and (
+             (source_scheme != redirect_scheme and redirect_scheme != "https")
+             or source_host != redirect_host
```
Removed test lines:
```
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(default_port_redirect_request, Request)
```
Added test lines:
```
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(default_port_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertEqual(
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(different_port_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertEqual(
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(downgrade_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertEqual(
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(to_explicit_port_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(to_implicit_port_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertEqual(
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(upgrade_redirect_request, Request)
tests/test_downloadermiddleware_redirect.py: self.assertEqual(
tests/test_downloadermiddleware_redirect.py: self.assertIsInstance(http_redirect_request, Request)
```
Label: N — same assertion kept; redirect cases added

## 46. GHSA-qv8j-hgpc-vrq8 | PyPI google-cloud-aiplatform | CWE-79 (input validation / injection)

https://github.com/googleapis/python-aiplatform/commit/8a00d43dbd24e95dbab6ea32c63ce0a5a1849480

Google Cloud Vertex AI SDK affected by Stored Cross-Site Scripting (XSS)

What the fix changed in the source:
```
--- vertexai/_genai/_evals_visualization.py
-     return f"""
-         <div id="summary-section"></div>
-         <div id="agent-info-section"></div>
-         <div id="details-section"></div>
-     </div>
-         var vizData_vertex_eval_sdk = {eval_result_json};
-     return f"""
-         <div id="summary-section"></div>
-         <div id="details-section"></div>
-     </div>
-         var vizData_vertex_eval_sdk = {eval_result_json};
-     return f"""
-     <div class="container">
-         var vizData_vertex_eval_sdk = {dataframe_json};
-     return f"""
+ import base64
+ import textwrap
+ def _encode_to_base64(data: str) -> str:
+     return base64.b64encode(data.encode("utf-8")).decode("utf-8")
+     payload_b64 = _encode_to_base64(eval_result_json)
+     return textwrap.dedent(
+         f"""
+         <    <div id="summary-section"></div>
+     <div id="agent-info-section"></div>
+     <div id="details-section"></div>
+         var vizData_vertex_eval_sdk = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob("{payload_b64}"), c => c.charCodeAt(0))));
+     )
+     payload_b64 = _encode_to_base64(eval_result_json)
+     return textwrap.dedent(
+         f"""
+         <    <div id="summary-section"></div>
+     <div id="details-section"></div>
+         var vizData_vertex_eval_sdk = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob("{payload_b64}"), c => c.charCodeAt(0))));
+     )
+     payload_b64 = _encode_to_base64(dataframe_json)
+     return textwrap.dedent(
+         f"""
+     <    <div class="container">
+         var vizData_vertex_eval_sdk = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob("{payload_b64}"), c => c.charCodeAt(0))));
+     )
```
Removed test lines:
```
tests/unit/vertexai/genai/test_evals.py: assert "my_function" in html_content
tests/unit/vertexai/genai/test_evals.py: assert "this is model response" in html_content
```
Added test lines:
```
tests/unit/vertexai/genai/test_evals.py: assert match
tests/unit/vertexai/genai/test_evals.py: assert "my_function" in decoded_json
tests/unit/vertexai/genai/test_evals.py: assert "this is model response" in decoded_json
tests/unit/vertexai/genai/test_evals.py: mock_display_module.HTML.assert_called_once()
tests/unit/vertexai/genai/test_evals.py: assert "new TextDecoder().decode" in html_content
tests/unit/vertexai/genai/test_evals.py: assert match
tests/unit/vertexai/genai/test_evals.py: assert "Test prompt with emoji 😊" in json.dumps(
tests/unit/vertexai/genai/test_evals.py: assert "Test response with emoji 😊" in json.dumps(
```
Label: Y — old test asserted raw model text inside the generated HTML (unescaped embedding, the XSS)

## 47. GHSA-q7q2-qf2q-rw3w | PyPI django | CWE-349 (other / unspecified)

https://github.com/django/django/commit/28e23306aa53bbbb8fb87db85f99d970b051026c

Django Vulnerable to Cache Poisoning

What the fix changed in the source:
```
--- django/core/handlers/base.py
-         http.fix_IE_for_attach,
-         http.fix_IE_for_vary,
--- django/http/utils.py
- def fix_IE_for_attach(request, response):
-     This function will prevent Django from serving a Content-Disposition header
-     while expecting the browser to cache it (only when the browser is IE). This
-     leads to IE not allowing the client to download.
-     useragent = request.META.get('HTTP_USER_AGENT', '').upper()
-     if 'MSIE' not in useragent and 'CHROMEFRAME' not in useragent:
-         return response
-     offending_headers = ('no-cache', 'no-store')
-     if response.has_header('Content-Disposition'):
-         try:
-             del response['Pragma']
-         except KeyError:
-             pass
-         if response.has_header('Cache-Control'):
-             cache_control_values = [value.strip() for value in
```
Removed test lines:
```
tests/regressiontests/utils/http.py: self.assertTrue('Vary' in response)
tests/regressiontests/utils/http.py: self.assertFalse('Vary' in response)
tests/regressiontests/utils/http.py: self.assertTrue('Vary' in response)
tests/regressiontests/utils/http.py: self.assertFalse('Vary' in response)
```
Added test lines:
```
(none)
```
Label: Y — fix removes fix_IE_for_vary; old tests asserted the Vary header is deleted for IE   [revised with source diff]

## 48. GHSA-2xpw-w6gg-jr37 | PyPI urllib3 | CWE-409 (resource / DoS / memory)

https://github.com/urllib3/urllib3/commit/d0fde3672e4a4093f7587858dccfc298eb66e46c

urllib3 streaming API improperly handles highly compressed data

What the fix changed in the source:
```
--- urllib3/__init__.py
- from connectionpool import (
-     connection_from_url,
-     get_host,
- from connectionpool import (
- from filepost import encode_multipart_formdata
+ from .connectionpool import (
+     connection_from_url,
+     get_host,
+ from .exceptions import (
+ from .response import HTTPResponse
+ from .filepost import encode_multipart_formdata
--- urllib3/connectionpool.py
- import gzip
- import zlib
- try:
-     from cStringIO import StringIO
- except ImportError:
-     from StringIO import StringIO # pylint: disable-msg=W0404
- from filepost import encode_multipart_formdata
- class HTTPError(Exception):
-     "Base exception used by this module."
-     pass
- class SSLError(Exception):
-     "Raised when SSL certificate fails in an HTTPS connection."
-     pass
- class MaxRetryError(HTTPError):
-     "Raised when the maximum number of retries is exceeded."
+ from .exceptions import SSLError, MaxRetryError, TimeoutError, HostChangedError
+ from .filepost import encode_multipart_formdata
+ from .response import HTTPResponse
+                 redirect=True, assert_same_host=True, **response_kw):
+         Additional parameters are passed to
+         ``HTTPResponse.from_httplib(r, **response_kw)``
+             response = HTTPResponse.from_httplib(httplib_response, **response_kw)
+                 redirect=True, **response_kw):
+                             redirect=redirect, **response_kw)
+                  redirect=True, encode_multipart=True, **response_kw):
+                             retries=retries, redirect=redirect, **response_kw)
--- urllib3/exceptions.py
+ class HTTPError(Exception):
+     "Base exception used by this module."
+     pass
+ class SSLError(Exception):
+     "Raised when SSL certificate fails in an HTTPS connection."
+     pass
+ class MaxRetryError(HTTPError):
+     "Raised when the maximum number of retries is exceeded."
+     pass
+ class TimeoutError(HTTPError):
+     "Raised when a socket timeout occurs."
+     pass
+ class HostChangedError(HTTPError):
+     "Raised when an existing pool gets a request for a foreign host."
+     pass
--- urllib3/poolmanager.py
- from connectionpool import HTTPConnectionPool, HTTPSConnectionPool, get_host
+ from .connectionpool import HTTPConnectionPool, HTTPSConnectionPool, get_host
--- urllib3/response.py
+ import gzip
```
Removed test lines:
```
test/test_connectionpool.py: self.assertEqual(r.status, 200, r.data)
```
Added test lines:
```
test/test_connectionpool.py: self.assertEqual(r.status, 200, r.data)
test/test_response.py: self.assertEqual(fp.tell(), fp.len)
test/test_response.py: self.assertEqual(r.data, 'foo')
test/test_response.py: self.assertEqual(fp.tell(), 0)
test/test_response.py: self.assertEqual(r.data, 'foo')
test/test_response.py: self.assertEqual(fp.tell(), fp.len)
test/test_response.py: if __name__ == '__main__':
```
Label: N — assertion moved

## 49. GHSA-jvff-x2qm-6286 | npm mathjs | CWE-915 (authn / authz / session)

https://github.com/josdejong/mathjs/commit/0aee2f61866e35ffa0aef915221cdf6b026ffdd4

mathjs Allows Improperly Controlled Modification of Dynamically-Determined Object Attributes

What the fix changed in the source:
```
--- src/utils/array.js
+   if (!Array.isArray(index)) {
+     throw new Error('Array expected for index')
+   }
--- src/utils/customs.js
- function getSafeProperty (object, prop) {
-   if (isSafeProperty(object, prop)) {
-   if (typeof object[prop] === 'function' && isSafeMethod(object, prop)) {
-     throw new Error('Cannot access method "' + prop + '" as a property')
- function setSafeProperty (object, prop, value) {
-   if (isSafeProperty(object, prop)) {
-   throw new Error('No access to property "' + prop + '"')
- function isSafeProperty (object, prop) {
-   if (!isPlainObject(object) && !Array.isArray(object)) {
-   if (hasOwnProperty(safeNativeProperties, prop)) {
-     return true
-   }
-   if (prop in Object.prototype) {
-     return false
-   }
+ export function getSafeProperty (object, prop) {
+   if (isSafeObjectProperty(object, prop) || isSafeArrayProperty(object, prop)) {
+   if (isSafeMethod(object, prop)) {
+     throw new Error(`Cannot access method "${prop}" as a property`)
+   }
+   if (object === null || object === undefined) {
+     throw new TypeError(`Cannot access property "${prop}": object is ${object}`)
+ export function setSafeProperty (object, prop, value) {
+   if (isSafeObjectProperty(object, prop) || isSafeArrayProperty(object, prop)) {
+   throw new Error(`No access to property "${prop}"`)
+ export function isSafeObjectProperty (object, prop) {
+   if (!isPlainObject(object)) {
+   return !(prop in Object.prototype)
+ }
+ export function isSafeArrayProperty (array, prop) {
+   if (!Array.isArray(array)) {
+   return (
+     typeof prop === 'number' ||
+     (typeof prop === 'string' && isInteger(prop)) ||
+     prop === 'length'
+   )
+ }
+ function isInteger (prop) {
+   return /^\d+$/.test(prop)
+ export function getSafeMethod (object, method) {
--- src/utils/map.js
- import { getSafeProperty, isSafeProperty, setSafeProperty } from './customs.js'
-     return isSafeProperty(this.wrappedObject, key) && key in this.wrappedObject
-     if (isSafeProperty(this.wrappedObject, key)) {
+ import {
+   getSafeProperty,
+   isSafeObjectProperty,
+   setSafeProperty
+ } from './customs.js'
+     return isSafeObjectProperty(this.wrappedObject, key) && key in this.wrappedObject
+     if (isSafeObjectProperty(this.wrappedObject, key)) {
```
Removed test lines:
```
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, '__proto__'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'constructor'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'length'), true)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'name'), true)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'arguments'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'caller'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'bar'), true)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object, 'co\u006Estructor'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object2, 'foo'), true)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object2, 'bar'), true)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object2, '__proto__'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeProperty(object2, 'constructor'), false)
```
Added test lines:
```
test/unit-tests/expression/security.test.js: assert.throws(function () {
test/unit-tests/expression/security.test.js: array = reviver('',{'mathjs':'ArrayNode'}).map().toJSON()['items'];
test/unit-tests/expression/security.test.js: func = functionAssignmentNode.toJSON()['params']['type'];
test/unit-tests/expression/security.test.js: assert.throws(function () {
test/unit-tests/type/matrix/DenseMatrix.test.js: assert.throws(function () {
test/unit-tests/type/matrix/DenseMatrix.test.js: assert.throws(function () {
test/unit-tests/type/matrix/SparseMatrix.test.js: assert.throws(function () {
test/unit-tests/type/matrix/SparseMatrix.test.js: assert.throws(function () {
test/unit-tests/utils/array.test.js: assert.throws(function () {
test/unit-tests/utils/array.test.js: assert.throws(function () {
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeObjectProperty(object, '__proto__'), false)
test/unit-tests/utils/customs.test.js: assert.strictEqual(isSafeObjectProperty(object, 'constructor'), false)
```
Label: N — function renamed (isSafeProperty to isSafeObjectProperty)

## 50. GHSA-4q3h-vp4r-prv2 | npm parse-server | CWE-327, CWE-345 (crypto / protocol / config)

https://github.com/parse-community/parse-server/commit/9b94083accb7f3e72c6b8126c195c7a03dd2dfd7

Parse Server: Account takeover via JWT algorithm confusion in Google auth adapter

What the fix changed in the source:
```
--- src/Adapters/Auth/apple.js
-   const { kid: keyId, alg: algorithm } = authUtils.getHeaderFromToken(token);
-       algorithms: algorithm,
+   const { kid: keyId } = authUtils.getHeaderFromToken(token);
+       algorithms: ['RS256'],
--- src/Adapters/Auth/facebook.js
-   const { kid: keyId, alg: algorithm } = authUtils.getHeaderFromToken(token);
-       algorithms: algorithm,
+   const { kid: keyId } = authUtils.getHeaderFromToken(token);
+       algorithms: ['RS256'],
--- src/Adapters/Auth/google.js
- const https = require('https');
- let cache = {};
- function getGoogleKeyByKeyId(keyId) {
-   if (cache[keyId] && cache.expiresAt > new Date()) {
-     return cache[keyId];
-   return new Promise((resolve, reject) => {
-     https
-       .get(`https://www.googleapis.com/oauth2/v3/certs`, res => {
-         let data = '';
-         res.on('data', chunk => {
-           data += chunk.toString('utf8');
-         });
-         res.on('end', () => {
-           const { keys } = JSON.parse(data);
-           const pems = keys.reduce(
+ const jwksClient = require('jwks-rsa');
+ const getGoogleKeyByKeyId = async (keyId, cacheMaxEntries, cacheMaxAge) => {
+   const client = jwksClient({
+     jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
+     cache: true,
+     cacheMaxEntries,
+     cacheMaxAge,
+   });
+   let key;
+   try {
+     key = await authUtils.getSigningKey(client, keyId);
+   } catch {
+     throw new Parse.Error(
+       Parse.Error.OBJECT_NOT_FOUND,
+       `Unable to find matching key for Key ID: ${keyId}`
+     );
+   return key;
+ };
+ async function verifyIdToken({ id_token: token, id }, { clientId, cacheMaxEntries, cacheMaxAge }) {
+   const { kid: keyId } = authUtils.getHeaderFromToken(token);
+   const ONE_HOUR_IN_MS = 3600000;
+   cacheMaxAge = cacheMaxAge || ONE_HOUR_IN_MS;
+   cacheMaxEntries = cacheMaxEntries || 5;
+   const googleKey = await getGoogleKeyByKeyId(keyId, cacheMaxEntries, cacheMaxAge);
+   const signingKey = googleKey.publicKey || googleKey.rsaPublicKey;
```
Removed test lines:
```
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(fakeDecodedToken.header.alg);
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(fakeDecodedToken.header.alg);
```
Added test lines:
```
spec/AuthenticationAdapters.spec.js: const header = Buffer.from('{"alg":"none","kid":"nonexistent-key","typ":"JWT"}').toString('base64url');
spec/AuthenticationAdapters.spec.js: const payload = Buffer.from('{"sub":"the_user_id","iss":"accounts.google.com","aud":"secret","exp":9999999999}').toString('base64url');
spec/AuthenticationAdapters.spec.js: expect(e.code).toBe(Parse.Error.OBJECT_NOT_FOUND);
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(['RS256']);
spec/AuthenticationAdapters.spec.js: expect(e.message).toBe('Unable to find matching key for Key ID: 789');
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(['RS256']);
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(['RS256']);
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(['RS256']);
spec/AuthenticationAdapters.spec.js: expect(jwt.verify.calls.first().args[2].algorithms).toEqual(['RS256']);
```
Label: Y — old test asserted jwt.verify algorithms come from the token header, i.e. the algorithm confusion

## 51. GHSA-xvp7-8vm8-xfxx | npm @actual-app/sync-server | CWE-209, CWE-215, CWE-219 (information exposure)

https://github.com/actualbudget/actual/commit/97482a082d502887ef22514b93e35e4c67f4f30f

Actual Sync-server Gocardless service is logging sensitive data including bearer tokens and account numbers

What the fix changed in the source:
```
--- packages/sync-server/src/app-gocardless/app-gocardless.js
- import { inspect } from 'util';
-           console.log('Something went wrong', inspect(error, { depth: null }));
-             inspect(error.response?.data || error, { depth: null }),
-           console.log('Something went wrong', inspect(error, { depth: null }));
+           console.log('Something went wrong', error.message);
+             error.message,
+             error.response?.data?.summary || error.response?.data?.detail || '',
+           console.log('Something went wrong', error.message || String(error));
--- packages/sync-server/src/app-gocardless/banks/integration-bank.js
-     console.debug(
-       'Available account properties for new institution integration',
-       { account: JSON.stringify(account) },
-     );
-     console.debug(
-       'Available (first 10) transactions properties for new integration of institution in sortTransactions function',
-       { top10Transactions: JSON.stringify(transactions.slice(0, 10)) },
-     );
-     console.debug(
-       'Available (first 10) transactions properties for new integration of institution in calculateStartingBalance function',
-       {
-         balances: JSON.stringify(balances),
-         top10SortedTransactions: JSON.stringify(
-           sortedTransactions.slice(0, 10),
-         ),
--- packages/sync-server/src/app-gocardless/util/handle-error.js
- import { inspect } from 'util';
-       console.log('Error', req.originalUrl, inspect(err, { depth: null }));
+       console.log('Error', req.originalUrl, err.message || String(err));
--- packages/sync-server/src/app-simplefin/app-simplefin.js
-     console.log(`Invalid SimpleFIN access key: ${accessKey}`);
+     console.log('Invalid SimpleFIN access key');
```
Removed test lines:
```
packages/sync-server/src/app-gocardless/banks/tests/integration_bank.spec.js: expect(consoleSpy).toHaveBeenCalledWith(
packages/sync-server/src/app-gocardless/banks/tests/integration_bank.spec.js: expect(sortedTransactions).toEqual(sortedTransactions);
packages/sync-server/src/app-gocardless/banks/tests/integration_bank.spec.js: expect(consoleSpy).toHaveBeenCalledWith(
packages/sync-server/src/app-gocardless/banks/tests/integration_bank.spec.js: expect(consoleSpy).toHaveBeenCalledWith(
```
Added test lines:
```
packages/sync-server/src/app-gocardless/banks/tests/integration_bank.spec.js: expect(sortedTransactions).toEqual([
```
Label: Y — fix removes debug logging of account data; old test asserted that logging happens   [revised with source diff]

## 52. GHSA-cvhv-6xm6-c3v4 | npm agents | CWE-79 (input validation / injection)

https://github.com/cloudflare/agents/commit/3f490d045844e4884db741afbb66ca1fe65d4093

Cloudflare Agents is Vulnerable to Reflected Cross-Site Scripting in the AI Playground's OAuth callback handler

What the fix changed in the source:
```
--- examples/mcp-client/src/client.tsx
+           error: null,
--- examples/mcp-client/src/server.ts
- import type { MCPClientOAuthResult } from "agents/mcp";
-       customHandler: (result: MCPClientOAuthResult) => {
-         if (result.authSuccess) {
-           return new Response("<script>window.close();</script>", {
-             headers: { "content-type": "text/html" },
-             status: 200
-           });
-         } else {
-           const safeError = JSON.stringify(result.authError || "Unknown error");
-           return new Response(
-             `<script>alert('Authentication failed: ' + ${safeError}); window.close();</script>`,
-             {
-               headers: { "content-type": "text/html" },
-               status: 200
-             }
+       customHandler: () => {
+         return new Response("<script>window.close();</script>", {
+           headers: { "content-type": "text/html" },
+           status: 200
+         });
--- packages/agents/src/index.ts
+   error: string | null;
+           error: serverConn?.connectionError ?? null,
--- packages/agents/src/mcp/client-connection.ts
+   connectionError: string | null = null;
--- packages/agents/src/mcp/client.ts
-   async handleCallbackRequest(req: Request) {
-     if (!conn.options.transport.authProvider) {
-       throw new Error(
-         "Trying to finalize authentication for a server connection without an authProvider"
-       );
-     }
-     const authProvider = conn.options.transport.authProvider;
-     authProvider.serverId = serverId;
-     const stateValidation = await authProvider.checkState(state);
-     if (!stateValidation.valid) {
-       this.clearServerAuthUrl(serverId);
-       if (this.mcpConnections[serverId]) {
-         this.mcpConnections[serverId].connectionState =
-           MCPConnectionState.FAILED;
-       this._onServerStateChanged.fire();
+ import escapeHtml from "escape-html";
+ export type MCPOAuthCallbackResult =
+   | { serverId: string; authSuccess: true; authError?: undefined }
+   | { serverId: string; authSuccess: false; authError: string };
+   private failConnection(
+     serverId: string,
+     error: string
+   ): MCPOAuthCallbackResult {
+     this.clearServerAuthUrl(serverId);
+     if (this.mcpConnections[serverId]) {
+       this.mcpConnections[serverId].connectionState = MCPConnectionState.FAILED;
+       this.mcpConnections[serverId].connectionError = error;
+     }
+     this._onServerStateChanged.fire();
+     return { serverId, authSuccess: false, authError: error };
+   }
```
Removed test lines:
```
packages/agents/src/tests/mcp/client-manager.test.ts: await expect(
packages/agents/src/tests/mcp/client-manager.test.ts: ).rejects.toThrow("Unauthorized: no code provided");
packages/agents/src/tests/mcp/client-manager.test.ts: await expect(
packages/agents/src/tests/mcp/client-manager.test.ts: ).rejects.toThrow(
```
Added test lines:
```
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authSuccess).toBe(false);
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authError).toBe("Unauthorized: no code provided");
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authSuccess).toBe(false);
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authError).toBe(
packages/agents/src/tests/mcp/client-manager.test.ts: expect(connection.connectionState).toBe("failed");
packages/agents/src/tests/mcp/client-manager.test.ts: expect(connection.connectionError).toBe("User denied access");
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authSuccess).toBe(false);
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authError).toBe(
packages/agents/src/tests/mcp/client-manager.test.ts: expect(connection.connectionError).toBe(
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authError).not.toContain("<script>");
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authError).not.toContain("</script>");
packages/agents/src/tests/mcp/client-manager.test.ts: expect(result.authSuccess).toBe(false);
```
Label: N — rejection was turned into a returned error; XSS checks added

## 53. GHSA-j63v-mwhm-56jx | npm @sigstore/oci | CWE-522 (other / unspecified)

https://github.com/sigstore/sigstore-js/commit/e4ca65c3ab3c675456ab9b0bd04217ceccad3558

@sigstore/oci sends the registry Authorization header to a cross-host blob-upload Location

What the fix changed in the source:
```
--- packages/cli/src/commands/attach.ts
-     const imageDigest = await this.getImageDigest(imageRef, credentials);
-     credentials: Credentials
+   RegistryFetchOptions,
+     'allow-private-origin': Flags.string({
+       description:
+         'allow an exact private registry, token, or storage origin (scheme://host:port); permits HTTP at that origin',
+       multiple: true,
+       multipleNonGreedy: true,
+     }),
+     const fetchOpts: RegistryFetchOptions = {
+       allowedPrivateOrigins: flags['allow-private-origin'],
+     };
+     const imageDigest = await this.getImageDigest(
+       imageRef,
+       credentials,
+       fetchOpts
+     );
+       fetchOpts,
+     credentials: Credentials,
+     fetchOpts: RegistryFetchOptions
+         fetchOpts,
--- packages/oci/src/credentials.ts
- const DOCKER_HUB_ALIASES = new Set([
+ export const DOCKER_HUB_ALIASES = new Set([
--- packages/oci/src/fetch.ts
- import fetch, { FetchOptions } from 'make-fetch-happen';
+ import fetch, { FetchOptions as TransportOptions } from 'make-fetch-happen';
+ import {
+   destinationAgent,
+   isNetworkPolicyError,
+   NetworkOptions,
+   NetworkPolicyError,
+   resolveProxy,
+   validateDestination,
+ } from './network';
+ type FetchOptions = TransportOptions & NetworkOptions;
+   const destination = validateDestination(url, options);
+   const proxy = resolveProxy(destination, options);
+   const transport: TransportOptions = proxy
+     ? { proxy: proxy.href, noProxy: [] }
+     : { agent: destinationAgent(destination, options) };
+       ...transport,
+       redirect: 'manual',
+       if (isNetworkPolicyError(reason)) {
+         throw new NetworkPolicyError(
+           'connection to a non-public destination was blocked'
+         );
+       }
--- packages/oci/src/image.ts
- import { Credentials } from './credentials';
-   return registry.endsWith('docker.io') ? DOCKER_DEFAULT_REGISTRY : registry;
+ import { Credentials, DOCKER_HUB_ALIASES } from './credentials';
+   return DOCKER_HUB_ALIASES.has(registry) ? DOCKER_DEFAULT_REGISTRY : registry;
--- packages/oci/src/index.ts
+ export type { RegistryFetchOptions } from './registry';
--- packages/oci/src/network.ts
+ Copyright 2026 The Sigstore Authors.
+ Licensed under the Apache License, Version 2.0 (the "License");
+ you may not use this file except in compliance with the License.
```
Removed test lines:
```
packages/oci/src/__tests__/registry.test.ts: expect(response.digest).toEqual(digest);
```
Added test lines:
```
packages/cli/src/__tests__/attach.test.ts: expect(result.args['image-uri']).toBe('localhost:5000/test:latest');
packages/cli/src/__tests__/attach.test.ts: expect(result.flags['allow-private-origin']).toEqual([
packages/cli/src/__tests__/attach.test.ts: expect(getImageDigest).toHaveBeenCalledWith(
packages/cli/src/__tests__/attach.test.ts: expect(attachArtifactToImage).toHaveBeenCalledWith(
packages/cli/src/__tests__/attach.test.ts: expect(getImageDigest).not.toHaveBeenCalled();
packages/cli/src/__tests__/attach.test.ts: expect(attachArtifactToImage).toHaveBeenCalledWith(
packages/cli/src/__tests__/attach.test.ts: expect(getRegistryCredentials).toHaveBeenCalledWith(
packages/cli/src/__tests__/attach.test.ts: expect(getImageDigest).toHaveBeenCalledWith(
packages/cli/src/__tests__/attach.test.ts: await expect(
packages/cli/src/__tests__/attach.test.ts: ).rejects.toThrow(/Error getting registry credentials/);
packages/cli/src/__tests__/attach.test.ts: expect(attachArtifactToImage).not.toHaveBeenCalled();
packages/cli/src/__tests__/attach.test.ts: await expect(
```
Label: N — unrelated digest assertion

## 54. GHSA-62vg-58rm-qff7 | npm @angular/router | CWE-400, CWE-405 (resource / DoS / memory)

https://github.com/angular/angular/commit/b0d2ba0f54e21cb57ea5a0ca0d8e6065f28e23a0

@angular/router: Denial of Service via Unmatched Empty-Path Outlet Route Matching in Server-Side Rendering (SSR)

What the fix changed in the source:
```
--- packages/router/src/recognize.ts
-         return this.processSegmentGroup(injector, sortedConfig, child, childOutlet, parentRoute);
-       scan((children, outletChildren) => {
-         children.push(...outletChildren);
-       }),
-       (outlet === PRIMARY_OUTLET || !emptyPathMatch(rawSegment, segments, route))
-             if (slicedSegments.length === 0 && segmentGroup.hasChildren()) {
-             if (childConfig.length === 0 && slicedSegments.length === 0) {
-             const matchedOnOutlet = getOutlet(route) === outlet;
-               map((child) => {
-                 return new TreeNode(snapshot, child instanceof TreeNode ? [child] : []);
+         return this.processSegment(
+           injector,
+           sortedConfig,
+           child,
+           child.segments,
+           childOutlet,
+           true,
+           parentRoute,
+         );
+       scan((children, outletChild) => {
+         if (outletChild instanceof TreeNode) {
+           children.push(outletChild);
+         }
+       }, [] as TreeNode<ActivatedRouteSnapshot>[]),
+       (outlet === PRIMARY_OUTLET ||
+         !emptyPathMatch(rawSegment, segments, route) ||
+         (!route.children?.length && !route.loadChildren) ||
+         (segments.length === 0 && !rawSegment.hasChildren()))
+             const matchedOnOutlet = getOutlet(route) === outlet;
+             if (matchedOnOutlet && slicedSegments.length === 0 && segmentGroup.hasChildren()) {
+             if (matchedOnOutlet && childConfig.length === 0 && slicedSegments.length === 0) {
+               switchMap((child) => {
+                 if (!matchedOnOutlet && !(child instanceof TreeNode)) {
+                   return noMatch(rawSegment);
+                 }
--- packages/router/src/utils/config_matching.ts
-   return segments.length === 0 && !segmentGroup.children[outlet];
+   return segments.length === 0 && !segmentGroup.hasChildren();
```
Removed test lines:
```
packages/router/test/recognize.spec.ts: ).toBeRejectedWithError(/Two segments cannot have the same outlet name: '1' and '2'/);
```
Added test lines:
```
packages/router/test/recognize.spec.ts: ).toBeRejectedWithError(/Cannot match any routes/);
packages/router/test/recognize.spec.ts: expect(canMatchCalls).toBe(1);
packages/router/test/recognize.spec.ts: ).toBeRejectedWithError(/Cannot match any routes/);
packages/router/test/recognize.spec.ts: expect(canMatchCalls).toBe(0);
packages/router/test/recognize.spec.ts: expect(canMatchCalls).toBe(1);
packages/router/test/recognize.spec.ts: expect(s1.root.firstChild!.children.length).toBe(1);
packages/router/test/recognize.spec.ts: expect(canMatchCalls).toBe(1);
packages/router/test/recognize.spec.ts: expect(s2.root.firstChild!.children.length).toBe(1);
packages/router/test/recognize.spec.ts: expect(s1.root.firstChild!.children.length).toBe(0);
packages/router/test/recognize.spec.ts: expect(s2.root.firstChild!.children.length).toBe(1);
packages/router/test/recognize.spec.ts: expect(s3.root.children.length).toBe(1);
packages/router/test/recognize.spec.ts: expect(s3.root.firstChild!.children.length).toBe(1);
```
Label: N — error message for the same rejection changed

## 55. GHSA-652x-m2gr-hppm | Go github.com/oauth2-proxy/oauth2-proxy/v7 | CWE-285, CWE-863 (authn / authz / session)

https://github.com/oauth2-proxy/oauth2-proxy/commit/0279fa7dff1752f1710707dbd1ffac839de8bbfc

OAuth2-Proxy's `--gitlab-group` GitLab Group Authorization config flag stopped working in v7.0.0

What the fix changed in the source:
```
--- providers/gitlab.go
- 	p.addGroupsToSession(ctx, s)
- }
- func (p *GitLabProvider) addGroupsToSession(ctx context.Context, s *sessions.SessionState) {
- 	for _, group := range p.Groups {
- 		s.Groups = append(s.Groups, fmt.Sprintf("group:%s", group))
- 	}
- 		} else {
- 			logger.Errorf("Warning: project %s is archived", project.Name)
+ 	for _, group := range userInfo.Groups {
+ 		s.Groups = append(s.Groups, fmt.Sprintf("group:%s", group))
+ 	}
+ 			continue
+ 		logger.Errorf("Warning: project %s is archived", project.Name)
```
Removed test lines:
```
providers/gitlab_test.go: expectedValue: []string{"project:my_group/my_project"},
providers/gitlab_test.go: expectedValue: nil,
providers/gitlab_test.go: expectedValue: []string{"project:my_profile/my_personal_project"},
providers/gitlab_test.go: expectedValue: nil,
providers/gitlab_test.go: expectedValue: nil,
providers/gitlab_test.go: expectedValue: []string{"group:foo"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:baz", "project:my_group/my_project", "project:my_profile/my_personal_project"},
providers/gitlab_test.go: expectedValue: nil,
```
Added test lines:
```
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar", "project:my_group/my_project"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar", "project:my_profile/my_personal_project"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar", "project:my_group/my_project", "project:my_profile/my_personal_project"},
providers/gitlab_test.go: expectedValue: []string{"group:foo", "group:bar"},
```
Label: Y — old expected group lists nil (groups not populated), the broken authorization behaviour

## 56. GHSA-cqvv-r3g3-26rf | Go github.com/free5gc/udm | CWE-327, CWE-347 (crypto / protocol / config)

https://github.com/free5gc/udm/commit/5e1479cc686f058992557669b13fd3761a1b6024

free5GC udm vulnerable to Invalid Curve Attack

What the fix changed in the source:
```
--- pkg/suci/suci.go
+ func checkOnCurve(curve elliptic.Curve, x, y *big.Int) error {
+ 	if x.Sign() == 0 && y.Sign() == 0 {
+ 		return nil
+ 	}
+ 	if !curve.IsOnCurve(x, y) {
+ 		return fmt.Errorf("crypto/elliptic: attempted operation on invalid point")
+ 	}
+ 	return nil
+ }
+ 	if err := checkOnCurve(elliptic.P256(), xUncompressed, yUncompressed); err != nil {
+ 		return "", err
+ 	}
```
Removed test lines:
```
pkg/suci/suci_test.go: expected: "imsi-2089300007487",
pkg/suci/suci_test.go: expected: "imsi-20893001002086",
pkg/suci/suci_test.go: expected: "imsi-20893001002086",
pkg/suci/suci_test.go: t.Errorf("TC%d err: %+v\n", i, err)
pkg/suci/suci_test.go: } else if supi != tc.expected {
pkg/suci/suci_test.go: t.Errorf("TC%d fail: supi[%s], expected[%s]\n", i, supi, tc.expected)
```
Added test lines:
```
pkg/suci/suci_test.go: expectedSupi: "imsi-2089300007487",
pkg/suci/suci_test.go: expectedErr:  nil,
pkg/suci/suci_test.go: expectedSupi: "imsi-20893001002086",
pkg/suci/suci_test.go: expectedErr:  nil,
pkg/suci/suci_test.go: expectedSupi: "imsi-20893001002086",
pkg/suci/suci_test.go: expectedErr:  nil,
pkg/suci/suci_test.go: expectedSupi: "",
pkg/suci/suci_test.go: expectedErr:  fmt.Errorf("crypto/elliptic: attempted operation on invalid point"),
pkg/suci/suci_test.go: if err.Error() != tc.expectedErr.Error() {
pkg/suci/suci_test.go: t.Errorf("TC%d fail: err[%s], expected[%s]\n", i, err, tc.expectedErr)
pkg/suci/suci_test.go: } else if supi != tc.expectedSupi {
pkg/suci/suci_test.go: t.Errorf("TC%d fail: supi[%s], expected[%s]\n", i, supi, tc.expectedSupi)
```
Label: N — test table restructured; invalid-point case added

## 57. GHSA-q98f-2x4p-prjr | Go github.com/pomerium/pomerium | CWE-200 (information exposure)

https://github.com/pomerium/pomerium/commit/b435f73e2b54088da2aca5e8c3aa1808293d6903

Exposure of debug and metrics endpoints in Pomerium

What the fix changed in the source:
```
--- config/config.go
+ 	MetricsPort string
+ 	DebugPort string
+ 		MetricsPort:  cfg.MetricsPort,
+ 		DebugPort:    cfg.DebugPort,
--- config/config_source.go
- 	ports, err := netutil.AllocatePorts(3)
+ 	ports, err := netutil.AllocatePorts(5)
+ 	metricsPort := ports[3]
+ 	debugPort := ports[4]
+ 		MetricsPort:  metricsPort,
+ 		DebugPort:    debugPort,
--- config/envoyconfig/builder.go
- 	localGRPCAddress string
- 	localHTTPAddress string
- 	filemgr          *filemgr.Manager
- 	reproxy          *reproxy.Handler
- 		localGRPCAddress: localGRPCAddress,
- 		localHTTPAddress: localHTTPAddress,
- 		filemgr:          fileManager,
- 		reproxy:          reproxyHandler,
+ 	localGRPCAddress    string
+ 	localHTTPAddress    string
+ 	localMetricsAddress string
+ 	filemgr             *filemgr.Manager
+ 	reproxy             *reproxy.Handler
+ 	localMetricsAddress string,
+ 		localGRPCAddress:    localGRPCAddress,
+ 		localHTTPAddress:    localHTTPAddress,
+ 		localMetricsAddress: localMetricsAddress,
+ 		filemgr:             fileManager,
+ 		reproxy:             reproxyHandler,
--- config/envoyconfig/clusters.go
+ 	metricsURL := &url.URL{
+ 		Scheme: "http",
+ 		Host:   b.localMetricsAddress,
+ 	}
+ 	controlMetrics, err := b.buildInternalCluster(ctx, cfg.Options, "pomerium-control-plane-metrics", []*url.URL{metricsURL}, upstreamProtocolAuto)
+ 	if err != nil {
+ 		return nil, err
+ 	}
+ 		controlMetrics,
--- config/envoyconfig/listeners.go
- 						Cluster: "pomerium-control-plane-http",
+ 						Cluster: "pomerium-control-plane-metrics",
--- config/envoyconfig/routes.go
- 		r, err := b.buildControlPlanePathRoute("/.pomerium/jwt", true)
- 		if err != nil {
- 			return nil, err
- 		}
- 		routes = append(routes, r)
- 		r, err = b.buildControlPlanePathRoute("/ping", false)
- 		if err != nil {
- 			return nil, err
- 		}
- 		routes = append(routes, r)
- 		r, err = b.buildControlPlanePathRoute("/healthz", false)
- 		if err != nil {
- 			return nil, err
- 		}
```
Removed test lines:
```
config/envoyconfig/routes_test.go: require.NoError(t, err)
config/envoyconfig/routes_test.go: require.NoError(t, err)
```
Added test lines:
```
(none)
```
Label: N — error checks removed

## 58. GHSA-f2rj-m42r-6jm2 | Go github.com/zalando/skipper | CWE-918 (input validation / injection)

https://github.com/zalando/skipper/commit/842634347da8fe77e396f66edea79d329fd72130

Skipper vulnerable to SSRF via X-Skipper-Proxy

What the fix changed in the source:
```
--- proxy/proxy.go
- 	backendIsProxyHeader    = "X-Skipper-Proxy"
- 	if _, ok := stateBag[filters.BackendIsProxyKey]; ok {
- 		forwardToProxy(r, rr)
- 	}
- func forwardToProxy(incoming, outgoing *http.Request) {
- 	outgoing.Header.Set(backendIsProxyHeader, proxyURL.String())
- 		Proxy:                 proxyFromHeader,
- func proxyFromHeader(req *http.Request) (*url.URL, error) {
- 	if u := req.Header.Get(backendIsProxyHeader); u != "" {
- 		req.Header.Del(backendIsProxyHeader)
- 		return url.Parse(u)
- 	}
- 	return nil, nil
- }
+ 	if _, ok := stateBag[filters.BackendIsProxyKey]; ok {
+ 		rr = forwardToProxy(r, rr)
+ 	}
+ type proxyUrlContextKey struct{}
+ func forwardToProxy(incoming, outgoing *http.Request) *http.Request {
+ 	return outgoing.WithContext(stdlibcontext.WithValue(outgoing.Context(), proxyUrlContextKey{}, proxyURL))
+ }
+ func proxyFromContext(req *http.Request) (*url.URL, error) {
+ 	proxyURL, _ := req.Context().Value(proxyUrlContextKey{}).(*url.URL)
+ 	if proxyURL != nil {
+ 		return proxyURL, nil
+ 	}
+ 	return nil, nil
+ 		Proxy:                 proxyFromContext,
```
Removed test lines:
```
proxy/proxy_test.go: if outgoing.URL.String() != ti.expectedRequestURL {
proxy/proxy_test.go: t.Errorf("request URLs are not equal, expected %s got %s",
proxy/proxy_test.go: if proxyURL != ti.expectedProxyURL {
proxy/proxy_test.go: t.Errorf("proxy URLs are not equal, expected %s got %s",
proxy/proxy_test.go: if err != nil {
proxy/proxy_test.go: t.Error(err)
proxy/proxy_test.go: if u1 != nil {
proxy/proxy_test.go: t.Errorf("expected nil but got %v", u1)
proxy/proxy_test.go: expectedProxyURL := "http://proxy.example.com"
proxy/proxy_test.go: if err != nil {
proxy/proxy_test.go: t.Error(err)
proxy/proxy_test.go: if u2.String() != expectedProxyURL {
```
Added test lines:
```
proxy/proxy_test.go: assert.Equal(t, ti.expectedRequestURL, outgoing.URL.String())
proxy/proxy_test.go: assert.NoError(t, err)
proxy/proxy_test.go: assert.Equal(t, ti.expectedProxyURL, proxyURL.String())
proxy/proxy_test.go: assert.NoError(t, err)
proxy/proxy_test.go: assert.Nil(t, proxyUrl)
```
Label: N — assertion style refactor

## 59. GHSA-7wq2-32h4-9hc9 | Go github.com/aws/aws-advanced-go-wrapper/awssql | CWE-470 (other / unspecified)

https://github.com/aws/aws-advanced-go-wrapper/commit/7b405f95fe71db644cd8336ba5fa28b41e89d03e

AWS Advanced Go Wrapper: Privilege Escalation in Aurora PostgreSQL Instance

What the fix changed in the source:
```
--- .test/test_framework/container/test_utils/aurora_test_utility.go
- 			retrieveTopologySQL = "SELECT SERVER_ID, SESSION_ID FROM aurora_replica_status() ORDER BY CASE WHEN SESSION_ID = 'MASTER_SESSION_ID' THEN 0 ELSE 1 END"
+ 			retrieveTopologySQL = "SELECT SERVER_ID, SESSION_ID FROM pg_catalog.aurora_replica_status() ORDER BY CASE WHEN SESSION_ID OPERATOR(pg_catalog.=) " +
+ 				"'MASTER_SESSION_ID' THEN 0 ELSE 1 END"
--- .test/test_framework/container/test_utils/driver_helper.go
- 		return fmt.Sprintf("select pg_sleep(%d)", seconds)
- 			return "SELECT aurora_db_instance_identifier() as id", nil
+ 		return fmt.Sprintf("select pg_catalog.pg_sleep(%d)", seconds)
+ 			return "SELECT pg_catalog.aurora_db_instance_identifier() as id", nil
--- awssql/driver_infrastructure/pg_database_dialects.go
- 	return "SELECT CONCAT(inet_server_addr(), ':', inet_server_port())"
- 	return "SELECT 'version', VERSION()"
- 	row := utils.GetFirstRowFromQuery(conn, "SELECT 1 FROM pg_proc LIMIT 1")
- 		"SELECT (setting LIKE '%rds_tools%') AS rds_tools, (setting LIKE '%aurora_stat_utils%') AS aurora_stat_utils FROM pg_settings "+
- 			"WHERE name='rds.extensions'")
- 	isReaderQuery := "SELECT pg_is_in_recovery()"
- 		"SELECT (setting LIKE '%aurora_stat_utils%') AS aurora_stat_utils FROM pg_settings WHERE name='rds.extensions'")
- 	hasTopology := utils.GetFirstRowFromQuery(conn, "SELECT 1 FROM aurora_replica_status() LIMIT 1")
- 	topologyQuery := "SELECT server_id, CASE WHEN SESSION_ID = 'MASTER_SESSION_ID' THEN TRUE ELSE FALSE END AS is_writer, " +
- 		"FROM aurora_replica_status() " +
- 		"WHERE EXTRACT(EPOCH FROM(NOW() - LAST_UPDATE_TIMESTAMP)) <= 300 OR SESSION_ID = 'MASTER_SESSION_ID' " +
- 		"OR LAST_UPDATE_TIMESTAMP IS NULL"
- 	hostIdQuery := "SELECT aurora_db_instance_identifier()"
- 	hostIdQuery := "SELECT server_id FROM aurora_replica_status() WHERE SESSION_ID = 'MASTER_SESSION_ID' AND SERVER_ID = aurora_db_instance_identifier()"
- 	return "select router_endpoint, load from aurora_limitless_router_endpoints()"
+ 	return "SELECT pg_catalog.CONCAT(pg_catalog.inet_server_addr(), ':', pg_catalog.inet_server_port())"
+ 	return "SELECT 'version', pg_catalog.VERSION()"
+ 	row := utils.GetFirstRowFromQuery(conn, "SELECT 1 FROM pg_catalog.pg_proc LIMIT 1")
+ 		"SELECT (setting LIKE '%rds_tools%') AS rds_tools, (setting LIKE '%aurora_stat_utils%') AS aurora_stat_utils FROM pg_catalog.pg_settings "+
+ 			"WHERE name OPERATOR(pg_catalog.=) 'rds.extensions'")
+ 	isReaderQuery := "SELECT pg_catalog.pg_is_in_recovery()"
+ 		"SELECT (setting LIKE '%aurora_stat_utils%') AS aurora_stat_utils FROM pg_catalog.pg_settings WHERE name OPERATOR(pg_catalog.=) 'rds.extensions'")
+ 	hasTopology := utils.GetFirstRowFromQuery(conn, "SELECT 1 FROM pg_catalog.aurora_replica_status() LIMIT 1")
+ 	topologyQuery := "SELECT server_id, CASE WHEN SESSION_ID OPERATOR(pg_catalog.=) 'MASTER_SESSION_ID' THEN TRUE ELSE FALSE END AS is_writer, " +
+ 		"FROM pg_catalog.aurora_replica_status() " +
+ 		"WHERE EXTRACT(EPOCH FROM(pg_catalog.NOW() OPERATOR(pg_catalog.-) LAST_UPDATE_TIMESTAMP)) OPERATOR(pg_catalog.<=) 300 OR SESSION_ID OPERATOR(pg_catalog.=) " +
+ 		"'MASTER_SESSION_ID' OR LAST_UPDATE_TIMESTAMP IS NULL"
+ 	hostIdQuery := "SELECT pg_catalog.aurora_db_instance_identifier()"
+ 	hostIdQuery := "SELECT server_id FROM pg_catalog.aurora_replica_status() WHERE SESSION_ID OPERATOR(pg_catalog.=) 'MASTER_SESSION_ID' AND SERVER_ID OPERATOR(pg_catalog.=)" +
+ 		" pg_catalog.aurora_db_instance_identifier()"
+ 	return "select router_endpoint, load from pg_catalog.aurora_limitless_router_endpoints()"
+ 	bgStatusQuery := "SELECT version, endpoint, port, role, status FROM pg_catalog.get_blue_green_fast_switchover_metadata(" +
+ 	topologyTableExistQuery := "SELECT 'pg_catalog.get_blue_green_fast_switchover_metadata'::regproc"
+ 	writerHostFuncExistQuery := "SELECT 1 AS tmp FROM information_schema.routines WHERE routine_schema OPERATOR(pg_catalog.=) 'rds_tools' " +
+ 		"AND routine_name OPERATOR(pg_catalog.=) 'multi_az_db_cluster_source_dbi_resource_id'"
+ 		"WHERE topology.id OPERATOR(pg_catalog.=) (SELECT multi_az_db_cluster_source_dbi_resource_id FROM rds_tools.multi_az_db_cluster_source_dbi_resource_id()) " +
+ 		"AND topology.id OPERATOR(pg_catalog.=) (SELECT dbi_resource_id FROM rds_tools.dbi_resource_id())"
--- examples/telemetry_metrics_otlp_example.go
- 	row := db.QueryRow("SELECT aurora_db_instance_identifier() as id")
+ 	row := db.QueryRow("SELECT pg_catalog.aurora_db_instance_identifier() as id")
--- examples/telemetry_metrics_xray_example.go
- 	row := db.QueryRow("SELECT aurora_db_instance_identifier() as id")
+ 	row := db.QueryRow("SELECT pg_catalog.aurora_db_instance_identifier() as id")
```
Removed test lines:
```
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT CONCAT(inet_server_addr(), ':', inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', VERSION()"
.test/test/pg_database_dialects_test.go: expectedIsDialectQuery := "SELECT 1 FROM pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT CONCAT(inet_server_addr(), ':', inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', VERSION()"
.test/test/pg_database_dialects_test.go: expectedPgIsDialectQuery := "SELECT 1 FROM pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT CONCAT(inet_server_addr(), ':', inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', VERSION()"
.test/test/pg_database_dialects_test.go: expectedPgIsDialectQuery := "SELECT 1 FROM pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedTopologyQuery := "SELECT 1 FROM aurora_replica_status() LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedLimitlessQuery := "select router_endpoint, load from aurora_limitless_router_endpoints()"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT CONCAT(inet_server_addr(), ':', inet_server_port())"
```
Added test lines:
```
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT pg_catalog.CONCAT(pg_catalog.inet_server_addr(), ':', pg_catalog.inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', pg_catalog.VERSION()"
.test/test/pg_database_dialects_test.go: expectedIsDialectQuery := "SELECT 1 FROM pg_catalog.pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT pg_catalog.CONCAT(pg_catalog.inet_server_addr(), ':', pg_catalog.inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', pg_catalog.VERSION()"
.test/test/pg_database_dialects_test.go: expectedPgIsDialectQuery := "SELECT 1 FROM pg_catalog.pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT pg_catalog.CONCAT(pg_catalog.inet_server_addr(), ':', pg_catalog.inet_server_port())"
.test/test/pg_database_dialects_test.go: expectedGetServerVersionQuery := "SELECT 'version', pg_catalog.VERSION()"
.test/test/pg_database_dialects_test.go: expectedPgIsDialectQuery := "SELECT 1 FROM pg_catalog.pg_proc LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedTopologyQuery := "SELECT 1 FROM pg_catalog.aurora_replica_status() LIMIT 1"
.test/test/pg_database_dialects_test.go: expectedLimitlessQuery := "select router_endpoint, load from pg_catalog.aurora_limitless_router_endpoints()"
.test/test/pg_database_dialects_test.go: expectedHostAliasQuery := "SELECT pg_catalog.CONCAT(pg_catalog.inet_server_addr(), ':', pg_catalog.inet_server_port())"
```
Label: Y — old tests asserted unqualified SQL (search_path hijackable); fixed queries are pg_catalog-qualified

## 60. GHSA-m4jx-6526-vvhm | Go github.com/nats-io/nats-server | CWE-400 (resource / DoS / memory)

https://github.com/nats-io/nats-server/commit/2e3c22672936f4980d343fb1d328b38919e74796

Denial of service in github.com/nats-io/nats-server/server

What the fix changed in the source:
```
--- server/accounts.go
+ 	if a.importFormsCycle(destination, from, to) {
+ 		return ErrServiceImportFormsCycle
+ 	}
+ func (a *Account) importFormsCycle(destination *Account, from, to string) bool {
+ 	if a.serviceExportOverlaps(to) {
+ 		if destination.serviceImportOverlaps(from) {
+ 			return true
+ 		}
+ 	}
+ 	return false
+ }
+ func (a *Account) serviceExportOverlaps(to string) bool {
+ 	a.mu.RLock()
+ 	defer a.mu.RUnlock()
+ 	for subj := range a.exports.services {
+ 		if to == subj || SubjectsCollide(to, subj) {
+ 			return true
+ 		}
+ 	}
+ 	return false
+ }
+ func (a *Account) serviceImportOverlaps(from string) bool {
+ 	a.mu.RLock()
+ 	defer a.mu.RUnlock()
+ 	for subj := range a.imports.services {
--- server/client.go
--- server/errors.go
+ 	ErrServiceImportFormsCycle = errors.New("service import forms cycle")
```
Removed test lines:
```
test/service_latency_test.go: if err != nil {
test/service_latency_test.go: t.Fatalf("Error on connect: %v", err)
test/service_latency_test.go: if err != nil {
test/service_latency_test.go: t.Fatalf("Error on connect: %v", err)
test/service_latency_test.go: if _, err := nc2.Request("help", []byte("hi"), time.Second); err != nil {
test/service_latency_test.go: t.Fatal("Did not get the reply")
test/service_latency_test.go: if _, err := nc2.Request("help", []byte("hi"), time.Second); err != nil {
test/service_latency_test.go: t.Fatal("Did not get the reply")
```
Added test lines:
```
test/service_latency_test.go: if _, err := server.ProcessConfigFile(conf); err == nil || !strings.Contains(err.Error(), server.ErrServiceImportFormsCycle.Error()) {
test/service_latency_test.go: t.Fatalf("Expected an error on cycle service import, got none")
test/service_latency_test.go: if _, err := server.ProcessConfigFile(conf); err == nil || !strings.Contains(err.Error(), server.ErrServiceImportFormsCycle.Error()) {
test/service_latency_test.go: t.Fatalf("Expected an error on cycle service import, got none")
test/service_latency_test.go: if _, err := server.ProcessConfigFile(conf); err == nil || !strings.Contains(err.Error(), server.ErrServiceImportFormsCycle.Error()) {
test/service_latency_test.go: t.Fatalf("Expected an error on cycle service import, got none")
```
Label: Y — fix rejects cyclic service imports; old test asserted requests through the cycle succeed   [revised with source diff]

## 61. GHSA-92xg-gmrq-5c3w | PyPI apache-airflow | CWE-250 (authn / authz / session)

https://github.com/apache/airflow/commit/03e01e76d2203d37aa645096df195b4328665f6d

Apache Airflow vulnerable to Execution with Unnecessary Privileges

What the fix changed in the source:
```
--- airflow/settings.py
- def prepare_syspath():
-     if DAGS_FOLDER not in sys.path:
-         sys.path.append(DAGS_FOLDER)
-     prepare_syspath()
+ def prepare_syspath_for_config_and_plugins():
+ def prepare_syspath_for_dags_folder():
+     if DAGS_FOLDER not in sys.path:
+         sys.path.append(DAGS_FOLDER)
+     prepare_syspath_for_config_and_plugins()
+     prepare_syspath_for_dags_folder()
```
Removed test lines:
```
tests/core/test_settings.py: mock_local_settings.assert_has_calls([call.prepare_syspath(), call.import_local_settings()])
```
Added test lines:
```
tests/core/test_settings.py: mock_local_settings.assert_has_calls(expected_calls)
tests/core/test_settings.py: assert mock_local_settings.mock_calls == expected_calls
```
Label: N — mock call expectation refactored

## 62. GHSA-w6xv-mf6f-r5f6 | PyPI scalyr-agent-2 | CWE-295 (crypto / protocol / config)

https://github.com/scalyr/scalyr-agent-2/commit/96d5f5bec734c7a0e7c64654cdb7aacc81fdc867

Scalyr Agent Missing SSL Certificate Validation

What the fix changed in the source:
```
--- scalyr_agent/compat.py
- PY2_post_equal_279 = PY2 and sys.version_info >= (2, 7, 9)
-         raise Exception("TODO - we should always fail since this means possible MITM")
+ PY2 = sys.version_info[0] == 2
+ PY3 = sys.version_info[0] == 3
+ PY2_pre_279 = PY2 and sys.version_info < (2, 7, 9)
+ PY3_pre_32 = PY3 and sys.version_info < (3, 2)
+ if PY2_pre_279 or PY3_pre_32:
+     try:
+         from backports.ssl_match_hostname import (
+             match_hostname as ssl_match_hostname,
+         )  # NOQA
+         from backports.ssl_match_hostname import CertificateError  # NOQA
+     except ImportError:
+         raise Exception("TODO - we should always fail since this means possible MITM")
+ else:
+     from ssl import match_hostname as ssl_match_hostname  # NOQA
+     from ssl import CertificateError  # type: ignore # NOQA
+ PY2_post_equal_279 = PY2 and sys.version_info >= (2, 7, 9)
+ PY26 = sys.version_info[0] == 2 and sys.version_info[1] == 6
+ PY_post_equal_279 = sys.version_info >= (2, 7, 9)
+         raise Exception(
+             "Missing backports.ssl_match_hostname module, hostname verification can't "
+             "be performed"
+         )
--- scalyr_agent/connection.py
- import os
- import subprocess
- import sys
- from tempfile import mkstemp
- from io import open
- __has_pure_python_tls__ = False
- try:
-     from tlslite import (  # pylint: disable=import-error
-         HTTPTLSConnection,
-         HandshakeSettings,
-     )
-     __has_pure_python_tls__ = True
- except Exception:
-     pass
-         use_tlslite,
+ from scalyr_agent.compat import ssl_match_hostname
+                     server, request_deadline, ca_file, intermediate_certs_file, headers,
+                 server, request_deadline, ca_file, intermediate_certs_file, headers,
+                 log.info("Using ScalyrHttpConnection/Httplib for HTTP(S) connections")
+             if not __has_ssl__:
+         self, server, request_deadline, ca_file, intermediate_certs_file, headers,
+         self._init_connection()
+         log.info("HttpConnection uses native os ssl")
+     def _init_connection(self):
+                 if __has_ssl__:
+                     ca_file = self._ca_file
+                     ca_file = None
+                 self.__connection = HTTPSConnectionWithTimeoutAndVerification(
+                     self._host,
+                     self._port,
+                     self._request_deadline,
+                     ca_file,
+                     __has_ssl__,
+                 )
```
Removed test lines:
```
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertTrue(pub.verify(sig, data))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertRaises(BadSignatureError, pub.verify, sig, data+b("bad"))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertTrue(pub2.verify(sig, data))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertTrue(pub.verify(sig1, data))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertTrue(pub.verify(sig2, data))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertTrue(pub.verify(sig3, data))
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertEqual(sig1, sig2)
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertEqual(sig1, sig3)
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertRaises(TypeError, SigningKey)
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertRaises(TypeError, VerifyingKey)
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertEqual(len(pub.to_string()), default.verifying_key_length)
scalyr_agent/third_party_tls/ecdsa/test_pyecdsa.py: self.assertEqual(len(sig), default.signature_length)
```
Added test lines:
```
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: if ssl._OPENSSL_API_VERSION == (0, 9, 8, 9, 15):
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: if cert_time[4] == "0":
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: if (ssl.OPENSSL_VERSION_INFO == (0, 9, 8, 15, 15) and
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: platform.linux_distribution() == ('debian', 'squeeze/sid', '')):
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: if cert_reqs == ssl.CERT_NONE:
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: if server_cert == SIGNED_CERTFILE:
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: elif server_cert == SIGNED_CERTFILE2:
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: self.assertIn(ssl.HAS_SNI, {True, False})
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: self.assertIn(ssl.HAS_ECDH, {True, False})
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: self.assertEqual(ssl.PROTOCOL_TLS, ssl.PROTOCOL_SSLv23)
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: with self.assertRaisesRegex(TypeError, "public constructor"):
scalyr_agent/third_party_tls/backports_ssl_match_hostname/maintainers/upstream/test_ssl.py: self.assertEqual(str(proto), '_SSLMethod.PROTOCOL_TLS')
```
Label: N — vendored TLS library swapped

## 63. GHSA-f7cr-7c2c-fm8r | PyPI ironic | CWE-200 (information exposure)

https://github.com/openstack/ironic/commit/affec224977174581d19a2b914772cb0409f633e

OpenStack Ironic Exposure of Sensitive Information to an Unauthorized Actor

What the fix changed in the source:
```
--- ironic/drivers/modules/agent_base_vendor.py
-             'node': node.as_dict()
+ import ast
+         ndict = node.as_dict()
+         if not context.show_password:
+             ndict['driver_info'] = ast.literal_eval(
+                 strutils.mask_password(ndict['driver_info'], "******"))
+             'node': ndict,
```
Removed test lines:
```
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: self.assertEqual(self.node.as_dict(), node['node'])
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: self.assertEqual(self.node.as_dict(), node['node'])
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: mock_get_node.assert_called_once_with(mock.ANY, 'fake uuid')
```
Added test lines:
```
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: expected = copy.deepcopy(self.node.as_dict())
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: self.assertEqual(expected, node['node'])
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: expected = copy.deepcopy(self.node.as_dict())
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: self.assertEqual(expected, node['node'])
ironic/tests/unit/drivers/modules/test_agent_base_vendor.py: mock_get_node.assert_called_once_with(mock.ANY, 'fake-uuid')
```
Label: Y — old test asserted the full node dict (with secrets) is returned; now the expected dict is masked

## 64. GHSA-5293-mq8x-g3xj | PyPI openapi-python-client | CWE-116, CWE-150, CWE-94 (input validation / injection)

https://github.com/openapi-generators/openapi-python-client/commit/1c99af478892e5bbe6583b92acba431c9dec9186

openapi-python-client: Malicious OpenAPI Documents can cause Arbitrary Code Generation

What the fix changed in the source:
```
--- end_to_end_tests/__init__.py
--- end_to_end_tests/functional_tests/helpers.py
- from typing import Any, Dict
- from typer.testing import Result
- from end_to_end_tests.generated_client import generate_client_from_inline_spec, GeneratedClientContext
-     name: str="generated_client",
-     config: str="",
-     extra_args: list[str] = [],
-         def generated_client(self):
-         setattr(cls, alias, pytest.fixture(scope="class")(_func))
-     extra_args: list[str] = [],
-     add_missing_sections = True,
-     assert schema_name in warnings.by_schema, f"Did not find warning for schema {schema_name} in output: {warnings.output}"
-     by_schema: Dict[str, str]
-                 self.by_schema[last_name] = output[0:match.start()]
-             output = output[match.end():]
+ from typing import Any
+ from typer.testing import Result
+ from end_to_end_tests.generated_client import GeneratedClientContext, generate_client_from_inline_spec
+     name: str = "generated_client",
+     config: str = "",
+     extra_args=None,
+     if extra_args is None:
+         extra_args = []
+         @classmethod
+         def generated_client(_cls):
+         setattr(cls, alias, pytest.fixture(scope="class")(classmethod(_func)))
+     extra_args=None,
+     add_missing_sections=True,
+     if extra_args is None:
+         extra_args = []
+     assert schema_name in warnings.by_schema, (
+         f"Did not find warning for schema {schema_name} in output: {warnings.output}"
+     )
+     by_schema: dict[str, str]
+                 self.by_schema[last_name] = output[0 : match.start()]
+             output = output[match.end() :]
--- end_to_end_tests/generated_client.py
- from pathlib import Path
- from attrs import define
-         except AttributeError:
-             assert False, (
-                 f"Couldn't find import \"{name}\" in \"{self.base_module}{module_path}\".\n"
-             )
-     openapi_document: str | None = None,
-     openapi_document: str,
-     extra_args: list[str] = [],
-     specify_output_path_explicitly: bool = True,
-     full_output_path = Path.cwd() / output_path
-     args = extra_args
-     if specify_output_path_explicitly:
-         args = [*args, "--output-path", str(full_output_path)]
-         args = [*args, "--overwrite"]
+ from pathlib import Path
+ from attrs import define
+         except AttributeError as e:
+             raise AssertionError(
+                 f'Couldn\'t find import "{name}" in "{self.base_module}{module_path}".\n'
+             ) from e
+     openapi_document: str | Path | None = None,
```
Removed test lines:
```
end_to_end_tests/functional_tests/generated_code_execution/test_docstrings.py: assert DocstringParser(post_simple_thing_sync).get_section("Args:") == [
end_to_end_tests/functional_tests/generated_code_execution/test_properties.py: with pytest.raises(Exception):
end_to_end_tests/functional_tests/generator_failure_cases/test_invalid_enums_and_consts.py: assert "Found conflicting enums named WithConflictingInlineNames12 with incompatible values" in generated_client.generator_resul
end_to_end_tests/functional_tests/generator_failure_cases/test_invalid_enums_and_consts.py: assert "Found conflicting enums named WithConflictingInlineNames12 with incompatible values" in generated_client.generator_resul
end_to_end_tests/test_end_to_end.py: assert (
end_to_end_tests/test_end_to_end.py: generated_content == expected_content
end_to_end_tests/test_end_to_end.py: assert (
tests/test_config.py: assert config.class_overrides["Class1"].model_dump() == override1
tests/test_config.py: assert config.class_overrides["Class2"].model_dump() == override2
tests/test_parser/test_openapi.py: assert (result, schemas, parameters) == (
tests/test_parser/test_openapi.py: assert isinstance(endpoint, Endpoint)
tests/test_parser/test_openapi.py: assert parameters == return_parameters
```
Added test lines:
```
end_to_end_tests/functional_tests/generated_code_execution/test_docstrings.py: assert DocstringParser(post_simple_thing_sync).get_section("Args:") == ["body (Thing | Unset): The thing."]
end_to_end_tests/functional_tests/generated_code_execution/test_properties.py: with pytest.raises(Exception):  # noqa: B017
end_to_end_tests/functional_tests/generator_failure_cases/test_invalid_enums_and_consts.py: assert (
end_to_end_tests/functional_tests/generator_failure_cases/test_invalid_enums_and_consts.py: assert (
end_to_end_tests/test_end_to_end.py: assert generated_content == expected_content, f"Unexpected output in {mismatch_file_path}"
end_to_end_tests/test_end_to_end.py: assert (g.output_path / generated_file).read_text() == (
fuzz/test_codegen.py: if kind == "string":
fuzz/test_codegen.py: elif kind == "integer":
fuzz/test_codegen.py: elif kind == "number":
fuzz/test_codegen.py: elif kind == "boolean":
fuzz/test_codegen.py: elif kind == "array":
fuzz/test_codegen.py: elif kind == "object":
```
Label: N — generator output and refactor assertions

## 65. GHSA-c67j-w6g6-q2cm | PyPI langchain-core | CWE-502 (other / unspecified)

https://github.com/langchain-ai/langchain/commit/d9ec4c5cc78960abd37da79b0250f5642e6f0ce6

LangChain serialization injection vulnerability enables secret extraction in dumps/loads APIs

What the fix changed in the source:
```
--- libs/core/langchain_core/load/__init__.py
-     from langchain_core.load.load import loads
- __all__ = ("Serializable", "dumpd", "dumps", "load", "loads")
+     from langchain_core.load.load import InitValidator, loads
+ __all__ = (
+     "InitValidator",
+     "Serializable",
+     "dumpd",
+     "dumps",
+     "load",
+     "loads",
+ )
+     "InitValidator": "load",
--- libs/core/langchain_core/load/_validation.py
+ Provides escape-based protection against injection attacks in serialized objects. The
+ approach uses an allowlist design: only dicts explicitly produced by
+ `Serializable.to_json()` are treated as LC objects during deserialization.
+ During serialization, plain dicts (user data) that contain an `'lc'` key are wrapped:
+ ```python
+ {"lc": 1, ...}  # user data that looks like LC object
+ {"__lc_escaped__": {"lc": 1, ...}}
+ ```
+ During deserialization, escaped dicts are unwrapped and returned as plain dicts,
+ NOT instantiated as LC objects.
+ from typing import Any
+ _LC_ESCAPED_KEY = "__lc_escaped__"
+ When a plain dict contains 'lc' key (which could be confused with LC objects),
+ we wrap it as {"__lc_escaped__": {...original...}}.
+ def _needs_escaping(obj: dict[str, Any]) -> bool:
+     A dict needs escaping if:
+     1. It has an `'lc'` key (could be confused with LC serialization format)
+     2. It has only the escape key (would be mistaken for an escaped dict)
+     return "lc" in obj or (len(obj) == 1 and _LC_ESCAPED_KEY in obj)
+ def _escape_dict(obj: dict[str, Any]) -> dict[str, Any]:
+     Example:
+         ```python
+         {"key": "value"}  # becomes {"__lc_escaped__": {"key": "value"}}
+         ```
+     return {_LC_ESCAPED_KEY: obj}
--- libs/core/langchain_core/load/dump.py
-         pretty: Whether to pretty print the json. If true, the json will be
-             indented with 2 spaces (if no indent is provided as part of kwargs).
-             Default is False.
-         kwargs: Additional arguments to pass to json.dumps
-     try:
-         obj = _dump_pydantic_models(obj)
-         if pretty:
-             indent = kwargs.pop("indent", 2)
-             return json.dumps(obj, default=default, indent=indent, **kwargs)
-         return json.dumps(obj, default=default, **kwargs)
-     except TypeError:
-         if pretty:
-             indent = kwargs.pop("indent", 2)
-             return json.dumps(to_json_not_implemented(obj), indent=indent, **kwargs)
-         return json.dumps(to_json_not_implemented(obj), **kwargs)
+ Provides `dumps` (to JSON string) and `dumpd` (to dict) for serializing
+ `Serializable` objects.
+ During serialization, plain dicts (user data) that contain an `'lc'` key are escaped
+ by wrapping them: `{"__lc_escaped__": {...original...}}`. This prevents injection
+ attacks where malicious data could trick the deserializer into instantiating
```
Removed test lines:
```
libs/core/tests/unit_tests/messages/test_ai.py: assert load(actual) == msg
libs/core/tests/unit_tests/messages/test_ai.py: assert load(actual) == chunk
libs/core/tests/unit_tests/prompts/test_dict.py: assert load(ser) == expected
libs/core/tests/unit_tests/test_messages.py: assert load(dumpd(message)) == message
```
Added test lines:
```
libs/core/tests/unit_tests/load/test_secret_injection.py: assert SENTINEL_VALUE not in reserialized, (
libs/core/tests/unit_tests/load/test_secret_injection.py: assert SENTINEL_VALUE not in repr(deserialized), (
libs/core/tests/unit_tests/load/test_secret_injection.py: assert MyModel(**(round_trip.message.additional_kwargs["parsed"])) == payload
libs/core/tests/unit_tests/load/test_secret_injection.py: assert deserialized.additional_kwargs["data"] == MALICIOUS_SECRET_DICT
libs/core/tests/unit_tests/load/test_secret_injection.py: assert isinstance(deserialized.additional_kwargs["data"], dict)
libs/core/tests/unit_tests/load/test_secret_injection.py: assert deserialized.metadata["data"] == MALICIOUS_SECRET_DICT
libs/core/tests/unit_tests/load/test_secret_injection.py: assert isinstance(deserialized.metadata["data"], dict)
libs/core/tests/unit_tests/load/test_secret_injection.py: assert deserialized["data"] == MALICIOUS_SECRET_DICT
libs/core/tests/unit_tests/load/test_secret_injection.py: assert isinstance(deserialized["data"], dict)
libs/core/tests/unit_tests/load/test_secret_injection.py: assert escape_count <= 2, (
libs/core/tests/unit_tests/load/test_secret_injection.py: assert escape_count <= 3, (
libs/core/tests/unit_tests/load/test_secret_injection.py: assert isinstance(deserialized.metadata["data"], dict)
```
Label: N — load() API changed (allow-list); the round-trip assertions are not the injection   [revised with source diff]

## 66. GHSA-r82h-mqw3-fc56 | PyPI plone-app-event | CWE-400 (resource / DoS / memory)

https://github.com/plone/plone.app.event/commit/1e3c83c15a24d1a789cdb012593505bc5620e28e

plone.app.event vulnerable to denial of service via iCalendar import

What the fix changed in the source:
```
--- setup.py
+         "requests",
--- src/plone/app/event/base.py
+ from html import unescape
+ from plone.app.event import _
+ from urllib.parse import urlsplit
+ from zope.interface import Invalid
+ def _normal_url_validator(value):
+     At least no javascript url, file url, etc.
+     See also the 'no_file_protocol_url' function in
+     plone.app.event.ical.importer, which needs to be stricter than this one.
+     if not value:
+         return True
+     url = value.lower()
+     parsed = urlsplit(url)
+     scheme = parsed.scheme
+     domain = parsed.netloc
+     if not scheme:
+         raise Invalid(_("URL not accepted"))
+     if scheme not in ("https", "http"):
+         raise Invalid(_("URL not accepted"))
+     if not domain:
+         raise Invalid(_("URL not accepted"))
+     unescaped_url = unescape(url)
+     if unescaped_url != url:
+         _normal_url_validator(unescaped_url)
+     return True
--- src/plone/app/event/dx/behaviors.py
+ from plone.app.event.base import _normal_url_validator
+         constraint=_normal_url_validator,
--- src/plone/app/event/ical/importer.py
- import urllib
-     container, ics_resource, event_type, sync_strategy=base.SYNC_KEEP_NEWER
-         transaction.get().commit()  # Commit before rename
-     if value and value.startswith("file:"):
-         raise Invalid(_("URLs with file: are not allowed."))
-                 ical_resource = urllib.request.urlopen(ical_url).read()
-             import_metadata = ical_import(
-                 self.context,
-                 ics_resource=ical_resource,
-                 event_type=event_type,
-                 sync_strategy=sync_strategy,
-             )
+ from html import unescape
+ from plone.app.event.base import _normal_url_validator
+ from urllib.parse import urlsplit
+ import logging
+ import os
+ import requests
+ logger = logging.getLogger(__name__)
+ MAXIMUM_ICAL_IMPORT_SIZE_BYTES = int(
+     os.getenv("MAXIMUM_ICAL_IMPORT_SIZE_BYTES", 100000)
+ )
+ MAXIMUM_ICAL_IMPORT_EVENTS = int(os.getenv("MAXIMUM_ICAL_IMPORT_EVENTS", 53))
+ class TooManyEventsToImport(ValueError):
+     def __init__(self, count, limit):
+         super().__init__(count, limit)
+         self.count = count
+         self.limit = limit
+     def __str__(self):
```
Removed test lines:
```
src/plone/app/event/tests/test_ical_import.py: self.assertIn("URLs with file: are not allowed.", self.browser.contents)
```
Added test lines:
```
src/plone/app/event/tests/test_base_module.py: self.assertTrue(validator("http://example.com"))
src/plone/app/event/tests/test_base_module.py: self.assertTrue(validator("https://example.com"))
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_base_module.py: with self.assertRaises(Invalid):
src/plone/app/event/tests/test_ical_import.py: self.assertIn("URL not accepted", self.browser.contents)
src/plone/app/event/tests/test_ical_import.py: self.assertTrue(validator("http://example.com"))
```
Label: N — error message text changed

## 67. GHSA-525j-hqq2-66r4 | npm openclaw | CWE-1327, CWE-284 (authn / authz / session)

https://github.com/openclaw/openclaw/commit/fbf11ebdb7110632f93926d0ac7b48f04cb44d77

OpenClaw: Sandbox browser CDP relay could expose DevTools protocol on 0.0.0.0

What the fix changed in the source:
```
--- src/agents/sandbox/browser.ts
-     if (cdpSourceRange) {
-       args.push("-e", `${CDP_SOURCE_RANGE_ENV_KEY}=${cdpSourceRange}`);
+   readDockerNetworkDriver,
+   readDockerNetworkGateway,
+     let effectiveCdpSourceRange = cdpSourceRange;
+     if (!effectiveCdpSourceRange) {
+       const driver = await readDockerNetworkDriver(browserDockerCfg.network);
+       const isBridgeLike = !driver || driver === "bridge";
+       if (isBridgeLike) {
+         const gateway = await readDockerNetworkGateway(browserDockerCfg.network);
+         if (gateway && !gateway.includes(":")) {
+           effectiveCdpSourceRange = `${gateway}/32`;
+         }
+       }
+     }
+     if (!effectiveCdpSourceRange && browserDockerCfg.network.trim().toLowerCase() === "none") {
+       effectiveCdpSourceRange = "127.0.0.1/32";
+     }
+     if (!effectiveCdpSourceRange) {
+       throw new Error(
+         `Cannot derive CDP source range for sandbox browser on network "${browserDockerCfg.network}". ` +
+           `Set agents.defaults.sandbox.browser.cdpSourceRange explicitly.`,
+       );
+     }
+     if (effectiveCdpSourceRange) {
+       args.push("-e", `${CDP_SOURCE_RANGE_ENV_KEY}=${effectiveCdpSourceRange}`);
--- src/agents/sandbox/constants.ts
- export const SANDBOX_BROWSER_SECURITY_HASH_EPOCH = "2026-02-28-no-sandbox-env";
+ export const SANDBOX_BROWSER_SECURITY_HASH_EPOCH = "2026-04-05-cdp-source-range";
--- src/agents/sandbox/docker.ts
+ export async function readDockerNetworkDriver(network: string): Promise<string | null> {
+   const result = await execDocker(
+     ["network", "inspect", "-f", "{{.Driver}}", network],
+     { allowFailure: true },
+   );
+   if (result.code !== 0) {
+     return null;
+   }
+   const driver = result.stdout.trim();
+   return driver || null;
+ }
+ export async function readDockerNetworkGateway(network: string): Promise<string | null> {
+   const result = await execDocker(
+     ["network", "inspect", "-f", "{{range .IPAM.Config}}{{println .Gateway}}{{end}}", network],
+     { allowFailure: true },
+   );
+   if (result.code !== 0) {
+     return null;
+   }
+   const gateways = result.stdout
+     .split(/\r?\n/)
+     .map((l) => l.trim())
+     .filter((l) => l && l !== "<no value>");
+   const gw = gateways.find((g) => !g.includes(":")) ?? gateways[0] ?? "";
+   return gw || null;
--- src/security/audit-extra.sync.ts
-   const browserExposurePaths: string[] = [];
-   const defaultBrowser = resolveSandboxConfigForAgent(cfg).browser;
-   if (
```
Removed test lines:
```
src/security/audit-sandbox-browser.test.ts: expect(finding?.severity).toBe("warn");
src/security/audit-sandbox-browser.test.ts: expect(finding?.detail).toContain("agents.defaults.sandbox.browser");
src/security/audit-sandbox-browser.test.ts: expect(
src/security/audit-sandbox-browser.test.ts: ).toBe(false);
```
Added test lines:
```
src/agents/sandbox/browser.create.test.ts: expect(envEntries).toContain("OPENCLAW_BROWSER_CDP_SOURCE_RANGE=172.21.0.1/32");
src/agents/sandbox/browser.create.test.ts: expect(envEntries).toContain("OPENCLAW_BROWSER_CDP_SOURCE_RANGE=10.0.0.0/24");
src/agents/sandbox/browser.create.test.ts: expect(dockerMocks.readDockerNetworkGateway).not.toHaveBeenCalled();
src/agents/sandbox/browser.create.test.ts: await expect(
src/agents/sandbox/browser.create.test.ts: ).rejects.toThrow(/Cannot derive CDP source range/);
src/agents/sandbox/browser.create.test.ts: await expect(
src/agents/sandbox/browser.create.test.ts: ).rejects.toThrow(/Cannot derive CDP source range/);
src/agents/sandbox/browser.create.test.ts: await expect(
src/agents/sandbox/browser.create.test.ts: ).rejects.toThrow(/Cannot derive CDP source range/);
src/agents/sandbox/browser.create.test.ts: expect(dockerMocks.readDockerNetworkGateway).not.toHaveBeenCalled();
src/agents/sandbox/browser.create.test.ts: expect(result).toBeDefined();
src/agents/sandbox/browser.create.test.ts: expect(envEntries).toContain("OPENCLAW_BROWSER_CDP_SOURCE_RANGE=127.0.0.1/32");
```
Label: N — audit expectations changed; not the exposure   [revised with source diff]

## 68. GHSA-7cwq-p8cr-h9qg | npm buttercup | CWE-916 (crypto / protocol / config)

https://github.com/buttercup/buttercup-core/commit/77fbcdfe4caf57486a3c83c07fc6d36bb0e1d3e1

Buttercup allows attackers to obtain the hash of the master password

What the fix changed in the source:
```
--- source/core/VaultManager.ts
--- source/core/VaultSource.ts
- import { getCredentials, setCredentials } from "../credentials/channel.js";
- import { VaultFormatID, VaultLiveSnapshot, VaultSourceID, VaultSourceStatus } from "../types.js";
-             const credentials = getCredentials((<Credentials>this._credentials).id);
-             if (credentials.masterPassword !== oldPassword) {
-         const newCreds = getCredentials(newCredentials.id);
-         newCreds.masterPassword = newPassword;
-         const credentials = getCredentials((this._credentials as Credentials).id);
-             snapshot.credentials.masterPassword
-             Credentials.fromCredentials(credentials, snapshot.credentials.masterPassword)
-         const { masterPassword } = getCredentials(vaultCredentials.id);
-         const { masterPassword } = getCredentials((<Credentials>this._credentials).id);
+ import { getCredentials, setCredentials } from "../credentials/memory/credentials.js";
+ import { getMasterPassword, setMasterPassword } from "../credentials/memory/password.js";
+ import { VaultFormatID, VaultLiveSnapshot, VaultSourceID, VaultSourceStatus } from "../types.js";
+             const masterPassword = getMasterPassword((<Credentials>this._credentials).id);
+             if (masterPassword !== oldPassword) {
+         setMasterPassword(newCredentials.id, newPassword);
+         const credentialsID = (this._credentials as Credentials).id;
+         const credentials = getCredentials(credentialsID);
+         const masterPassword = getMasterPassword(credentialsID);
+             masterPassword,
+             snapshot.masterPassword
+             Credentials.fromCredentials(credentials, snapshot.masterPassword)
+         const masterPassword = getMasterPassword(vaultCredentials.id);
+         const masterPassword = getMasterPassword((<Credentials>this._credentials).id);
--- source/credentials/Credentials.ts
- import { credentialsAllowsPurpose, getCredentials, setCredentials } from "./channel.js";
-         if (credentialsData.masterPassword !== masterPassword) {
-     static fromSecureString(content: string, masterPassword: string): Promise<Credentials> {
-         return decrypt(unsignEncryptedContent(content), masterPassword)
-             .then((decryptedContent: string) => JSON.parse(decryptedContent))
-             .then((credentialsData: any) => {
-                 if (credentialsData.datasource) {
-                     if (typeof credentialsData.datasource === "string") {
-                         credentialsData.datasource = JSON.parse(credentialsData.datasource);
-                     }
-                     if (credentialsData.username) {
-                         credentialsData.datasource.username = credentialsData.username;
-                         delete credentialsData.username;
-                     }
-                     if (credentialsData.password) {
+ import { credentialsAllowsPurpose, getCredentials, setCredentials } from "./memory/credentials.js";
+ import { getMasterPassword, setMasterPassword } from "./memory/password.js";
+         const credentialsPassword = getMasterPassword(credentials.id);
+         if (credentialsPassword !== masterPassword) {
+     static async fromSecureString(content: string, masterPassword: string): Promise<Credentials> {
+         const decryptedContent = await decrypt(unsignEncryptedContent(content), masterPassword);
+         const credentialsData = JSON.parse(decryptedContent);
+         if (credentialsData.datasource) {
+             if (typeof credentialsData.datasource === "string") {
+                 credentialsData.datasource = JSON.parse(credentialsData.datasource);
+             }
+             if (credentialsData.username) {
+                 credentialsData.datasource.username = credentialsData.username;
+                 delete credentialsData.username;
+             }
+             if (credentialsData.password) {
+                 credentialsData.datasource.password = credentialsData.password;
```
Removed test lines:
```
test/integration/openCredentials.spec.js: expect(datasource.initData).to.have.property("masterPassword", "test");
test/integration/openCredentials.spec.js: expect(datasource.loadData).to.have.property("masterPassword", "test");
```
Added test lines:
```
test/integration/openCredentials.spec.js: expect(datasource.initData).to.have.nested.property(
test/integration/openCredentials.spec.js: expect(datasource.loadData).to.have.nested.property(
```
Label: Y — fix moves the master password out of credential data; old test asserted it is stored there   [revised with source diff]

## 69. GHSA-w4gp-fjgq-3q4g | npm happy-dom | CWE-201 (information exposure)

https://github.com/capricorn86/happy-dom/commit/68324c21d7b98f53f7bb5a7b3e185bda7106e751

Happy DOM's fetch credentials include uses page-origin cookies instead of target-origin cookies

What the fix changed in the source:
```
--- packages/happy-dom/src/cookie/CookieContainer.ts
- 				(!url || CookieURLUtility.cookieMatchesURL(cookie, url || cookie.originURL))
+ 				(!url || CookieURLUtility.cookieMatchesURL(cookie, url))
--- packages/happy-dom/src/fetch/utilities/FetchRequestHeaderUtility.ts
- 				originURL,
+ 				options.request[PropertySymbol.url],
```
Removed test lines:
```
packages/happy-dom/test/fetch/SyncFetch.test.ts: expect(requestArgs).toBe(
```
Added test lines:
```
packages/happy-dom/test/fetch/SyncFetch.test.ts: expect(requestArgs).toEqual([
```
Label: ? — cookie-origin change; expected request args not visible   [revised with source diff]

## 70. GHSA-gq9c-wg68-gwj2 | npm openclaw | CWE-22 (input validation / injection)

https://github.com/openclaw/openclaw/commit/7f0489e4731c8d965d78d6eac4a60312e46a9426

OpenClaw has a path traversal in browser trace/download output paths may allow arbitrary file writes

What the fix changed in the source:
```
--- src/browser/routes/agent.act.ts
-     const out = toStringOrEmpty(body.path) || undefined;
-         path: out,
-         path: out,
+ import { DEFAULT_DOWNLOAD_DIR, resolvePathWithinRoot } from "./path-output.js";
+     const out = toStringOrEmpty(body.path) || "";
+       let downloadPath: string | undefined;
+       if (out.trim()) {
+         const downloadPathResult = resolvePathWithinRoot({
+           rootDir: DEFAULT_DOWNLOAD_DIR,
+           requestedPath: out,
+           scopeLabel: "downloads directory",
+         });
+         if (!downloadPathResult.ok) {
+           res.status(400).json({ error: downloadPathResult.error });
+           return;
+         }
+         downloadPath = downloadPathResult.path;
+       }
+         path: downloadPath,
+       const downloadPathResult = resolvePathWithinRoot({
+         rootDir: DEFAULT_DOWNLOAD_DIR,
+         requestedPath: out,
+         scopeLabel: "downloads directory",
+       });
+       if (!downloadPathResult.ok) {
+         res.status(400).json({ error: downloadPathResult.error });
+         return;
+       }
--- src/browser/routes/agent.debug.ts
- import { resolvePreferredOpenClawTmpDir } from "../../infra/tmp-openclaw-dir.js";
- const DEFAULT_TRACE_DIR = resolvePreferredOpenClawTmpDir();
-       const tracePath = out.trim() || path.join(dir, `browser-trace-${id}.zip`);
+ import { DEFAULT_TRACE_DIR, resolvePathWithinRoot } from "./path-output.js";
+       const tracePathResult = resolvePathWithinRoot({
+         rootDir: dir,
+         requestedPath: out,
+         scopeLabel: "trace directory",
+         defaultFileName: `browser-trace-${id}.zip`,
+       });
+       if (!tracePathResult.ok) {
+         res.status(400).json({ error: tracePathResult.error });
+         return;
+       }
+       const tracePath = tracePathResult.path;
--- src/browser/routes/path-output.ts
+ import path from "node:path";
+ import { resolvePreferredOpenClawTmpDir } from "../../infra/tmp-openclaw-dir.js";
+ export const DEFAULT_BROWSER_TMP_DIR = resolvePreferredOpenClawTmpDir();
+ export const DEFAULT_TRACE_DIR = DEFAULT_BROWSER_TMP_DIR;
+ export const DEFAULT_DOWNLOAD_DIR = path.join(DEFAULT_BROWSER_TMP_DIR, "downloads");
+ export function resolvePathWithinRoot(params: {
+   rootDir: string;
+   requestedPath: string;
+   scopeLabel: string;
+   defaultFileName?: string;
+ }): { ok: true; path: string } | { ok: false; error: string } {
+   const root = path.resolve(params.rootDir);
+   const raw = params.requestedPath.trim();
+   if (!raw) {
```
Removed test lines:
```
extensions/bluebubbles/src/monitor.test.ts: expect(res.statusCode).toBe(400);
```
Added test lines:
```
extensions/bluebubbles/src/monitor.test.ts: expect(res.statusCode).toBe(408);
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(res.error).toContain("Invalid path");
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(pwMocks.traceStopViaPlaywright).not.toHaveBeenCalled();
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(res.ok).toBe(true);
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(res.path).toContain("safe-trace.zip");
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(pwMocks.traceStopViaPlaywright).toHaveBeenCalledWith(
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(waitRes.error).toContain("Invalid path");
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(pwMocks.waitForDownloadViaPlaywright).not.toHaveBeenCalled();
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(downloadRes.error).toContain("Invalid path");
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(pwMocks.downloadViaPlaywright).not.toHaveBeenCalled();
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(res.ok).toBe(true);
src/browser/server.agent-contract-form-layout-act-commands.test.ts: expect(pwMocks.waitForDownloadViaPlaywright).toHaveBeenCalledWith(
```
Label: N — unrelated status code change

## 71. GHSA-2xp9-vwfh-vxw4 | npm next | CWE-1395 (other / unspecified)

https://github.com/vercel/next.js/commit/3a15b4ac6ac8e70b1a9b18ecc18e8434462899b3

Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used

What the fix changed in the source:
```
--- packages/next/src/build/webpack/loaders/next-image-loader/blur.ts
- const VALID_BLUR_EXT = ['jpeg', 'png', 'webp', 'avif'] // should match other usages
+ const VALID_BLUR_EXT = ['jpeg', 'png', 'webp'] // should match other usages
--- packages/next/src/client/legacy/image.tsx
-           const VALID_BLUR_EXT = ['jpeg', 'png', 'webp', 'avif'] // should match next-image-loader
+   let isStaticAvif = false
+     isStaticAvif = /\.avif(?:\?|$)/i.test(staticSrc)
+   if (isStaticAvif && placeholder === 'blur' && !blurDataURL) {
+     placeholder = 'empty'
+   }
+           const VALID_BLUR_EXT = ['jpeg', 'png', 'webp'] // should match next-image-loader
--- packages/next/src/server/image-optimizer.ts
- const BYPASS_TYPES = [SVG, ICO, ICNS, BMP, JXL, HEIC]
-         'VipsForeignLoadHeif', // avif
+ const BYPASS_TYPES = [SVG, ICO, ICNS, BMP, JXL, HEIC, AVIF]
--- packages/next/src/shared/lib/get-img-props.ts
-       const VALID_BLUR_EXT = ['jpeg', 'png', 'webp', 'avif'] // should match next-image-loader
+   let isStaticAvif = false
+     isStaticAvif = /\.avif(?:\?|$)/i.test(staticSrc)
+   if (isStaticAvif && placeholder === 'blur' && !blurDataURL) {
+     placeholder = 'empty'
+   }
+       const VALID_BLUR_EXT = ['jpeg', 'png', 'webp'] // should match next-image-loader
```
Removed test lines:
```
test/e2e/image-optimizer/util.ts: expect(res.headers.get('Content-Type')).toContain('image/jpeg')
test/e2e/image-optimizer/util.ts: expect(res.headers.get('Content-Type')).toBe('image/webp')
```
Added test lines:
```
test/e2e/image-optimizer/sharp.test.ts: await expect(
test/e2e/image-optimizer/sharp.test.ts: ).rejects.toThrow()
test/e2e/image-optimizer/util.ts: expect(buffer).toEqual(source)
test/e2e/image-optimizer/util.ts: expect(res.headers.get('Content-Length')).toBe(
test/e2e/image-optimizer/util.ts: Buffer.byteLength(source).toString()
test/e2e/image-optimizer/util.ts: expect(res.headers.get('Content-Type')).toContain('image/avif')
test/e2e/image-optimizer/util.ts: expect(res.headers.get('Content-Type')).toBe('image/avif')
test/unit/next-image-get-img-props.test.ts: expect(props.style).toStrictEqual({ color: 'transparent' })
test/unit/next-image-get-img-props.test.ts: expect(props.style?.backgroundImage).toContain(blurDataURL)
test/unit/next-image-legacy.test.ts: expect($('noscript').length).toBe(0)
test/unit/next-image-legacy.test.ts: expect($.html()).not.toContain('background-image')
test/unit/next-image-legacy.test.ts: expect($('noscript').length).toBe(1)
```
Label: Y — fix stops processing AVIF; old test asserted AVIF input is transcoded   [revised with source diff]

## 72. GHSA-77hf-7fqf-f227 | npm openclaw | CWE-400, CWE-409 (resource / DoS / memory)

https://github.com/openclaw/openclaw/commit/0dbb92dd2bcf9a32379d11c0f11ed016669dae3e

OpenClaw skills-install-download: tar.bz2 extraction bypassed archive safety parity checks (local DoS)

What the fix changed in the source:
```
--- src/agents/skills-install-download.ts
-   isWindowsDrivePath,
-   resolveArchiveOutputPath,
-   stripArchivePath,
-   validateArchiveEntryPath,
- } from "../infra/archive-path.js";
- import { extractArchive as extractArchiveSafe } from "../infra/archive.js";
-       for (const line of verboseResult.stdout.split("\n")) {
-         const trimmed = line.trim();
-         if (!trimmed) {
-           continue;
-         }
-         const typeChar = trimmed[0];
-         if (typeChar === "l" || typeChar === "h" || trimmed.includes(" -> ")) {
-             stderr: "tar archive contains link entries; refusing to extract for safety",
-       for (const entry of entries) {
+ import { createHash } from "node:crypto";
+ import { isWindowsDrivePath } from "../infra/archive-path.js";
+   createTarEntrySafetyChecker,
+   extractArchive as extractArchiveSafe,
+ } from "../infra/archive.js";
+ const TAR_VERBOSE_MONTHS = new Set([
+   "Jan",
+   "Feb",
+   "Mar",
+   "Apr",
+   "May",
+   "Jun",
+   "Jul",
+   "Aug",
+   "Sep",
+   "Oct",
+   "Nov",
+   "Dec",
+ ]);
+ const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
+ function mapTarVerboseTypeChar(typeChar: string): string {
+   switch (typeChar) {
+     case "l":
+       return "SymbolicLink";
+     case "h":
--- src/infra/archive.ts
- type TarEntryInfo = { path: string; type: string; size: number };
-     const strip = Math.max(0, Math.floor(params.stripComponents ?? 0));
-     let entryCount = 0;
-     const budget = createByteBudgetTracker(limits);
-         strip,
-           const info = readTarEntryInfo(entry);
-             validateArchiveEntryPath(info.path);
-             const relPath = stripArchivePath(info.path, strip);
-             if (!relPath) {
-               return;
-             }
-             validateArchiveEntryPath(relPath);
-             resolveArchiveOutputPath({
-               rootDir: params.destDir,
-               relPath,
+ export type TarEntryInfo = { path: string; type: string; size: number };
+ const BLOCKED_TAR_ENTRY_TYPES = new Set([
+   "SymbolicLink",
```
Removed test lines:
```
src/infra/archive.test.ts: await expect(
src/infra/archive.test.ts: ).rejects.toThrow("archive size exceeds limit");
```
Added test lines:
```
src/agents/skills-install.download.test.ts: expect(result.ok).toBe(false);
src/agents/skills-install.download.test.ts: expect(result.stderr).toContain("changed during safety preflight");
src/agents/skills-install.download.test.ts: expect(extractionAttempted).toBe(false);
src/infra/archive.test.ts: await expect(
src/infra/archive.test.ts: ).rejects.toThrow("archive size exceeds limit");
```
Label: N — same assertion re-added; tests added

## 73. GHSA-gw2g-hhc9-wgjh | Go github.com/hashicorp/consul | CWE-862 (authn / authz / session)

https://github.com/hashicorp/consul/commit/706866fa0016b0aa302679f9c648859050d19b2e

Missing Authorization in HashiCorp Consul

What the fix changed in the source:
```
--- agent/structs/aclfilter/filter.go
- 		v.QueryMeta.ResultsFilteredByACLs = f.filterNodeDump(&v.Dump)
+ 		if f.filterNodeDump(&v.Dump) {
+ 			v.QueryMeta.ResultsFilteredByACLs = true
+ 		}
+ 		if f.filterNodeDump(&v.ImportedDump) {
+ 			v.QueryMeta.ResultsFilteredByACLs = true
+ 		}
--- agent/structs/structs_oss.go
- func (_ *NodeInfo) FillAuthzContext(_ *acl.AuthorizerContext) {}
+ func (n *NodeInfo) FillAuthzContext(ctx *acl.AuthorizerContext) {
+ 	ctx.Peer = n.PeerName
+ }
```
Removed test lines:
```
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.Len(t, list.Dump, 1)
agent/structs/aclfilter/filter_test.go: require.False(t, list.QueryMeta.ResultsFilteredByACLs, "ResultsFilteredByACLs should be false")
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.Empty(t, list.Dump)
agent/structs/aclfilter/filter_test.go: require.True(t, list.QueryMeta.ResultsFilteredByACLs, "ResultsFilteredByACLs should be true")
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.Len(t, list.Dump, 1)
agent/structs/aclfilter/filter_test.go: require.Empty(t, list.Dump[0].Services)
```
Added test lines:
```
agent/structs/aclfilter/filter_test.go: require.Equal(t, tc.expect, list)
agent/structs/aclfilter/filter_test.go: expect: &structs.IndexedNodeDump{
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: expect: &structs.IndexedNodeDump{
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: expect: &structs.IndexedNodeDump{
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
agent/structs/aclfilter/filter_test.go: expect: &structs.IndexedNodeDump{
agent/structs/aclfilter/filter_test.go: require.NoError(t, err)
```
Label: N — assertions moved to a table

## 74. GHSA-8mxv-9xhp-86h4 | Go github.com/rclone/rclone | CWE-200, CWE-319, CWE-522 (crypto / protocol / config)

https://github.com/rclone/rclone/commit/9328763d1b73db71e97c0332b19e3747abeb9191

rclone: S3 Redirect Sanitization Omits IBM IAM Bearer Tokens and SSE-C Keys

What the fix changed in the source:
```
--- backend/s3/s3.go
- 		req.Header.Del("X-Amz-Security-Token")
- 	client := &http.Client{Timeout: time.Second * 3}
+ var s3RedirectSecretHeaders = []string{
+ 	"X-Amz-Security-Token", // AWS STS session token
+ 	"Authorization",        // e.g. IBM IAM bearer token
+ 	"ibm-service-instance-id",
+ 	"X-Amz-Server-Side-Encryption-Customer-Algorithm",
+ 	"X-Amz-Server-Side-Encryption-Customer-Key",
+ 	"X-Amz-Server-Side-Encryption-Customer-Key-Md5",
+ 	"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm",
+ 	"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key",
+ 	"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5",
+ 	"Referer", // may be a presigned request
+ }
+ 	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
+ 		return fmt.Errorf("refusing to follow insecure redirect from HTTPS to HTTP: %s", req.URL.Redacted())
+ 	}
+ 		for _, header := range s3RedirectSecretHeaders {
+ 			req.Header.Del(header)
+ 		}
+ 	client := &http.Client{Timeout: time.Second * 3, CheckRedirect: s3CheckRedirect}
```
Removed test lines:
```
backend/s3/s3_test.go: assert.Empty(t, r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Equal(t, "token", r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Empty(t, r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Equal(t, "date", r.Header.Get("X-Amz-Date"))
backend/s3/s3_test.go: assert.Empty(t, r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Equal(t, "date", r.Header.Get("X-Amz-Date"))
backend/s3/s3_test.go: assert.Equal(t, "token", r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Equal(t, "token", r.Header.Get("X-Amz-Security-Token"))
backend/s3/s3_test.go: assert.Equal(t, "token", r.Header.Get("X-Amz-Security-Token"))
```
Added test lines:
```
backend/s3/s3_test.go: assert.Empty(t, r.Header.Get(header), "%s should have been stripped", header)
backend/s3/s3_test.go: assert.Empty(t, r.Header.Get(header), "%s should have been stripped", header)
backend/s3/s3_test.go: assert.Equal(t, "date", r.Header.Get("X-Amz-Date"))
backend/s3/s3_test.go: assert.Equal(t, value, r.Header.Get(header), "%s should have been preserved", header)
backend/s3/s3_test.go: require.NoError(t, err)
backend/s3/s3_test.go: {"SameHostDowngrade", "https://bucket.example.com/", "http://bucket.example.com/redirected"},
backend/s3/s3_test.go: {"CrossHostDowngrade", "https://bucket.example.com/", "http://evil.example.com/redirected"},
backend/s3/s3_test.go: require.Error(t, err)
backend/s3/s3_test.go: assert.Contains(t, err.Error(), "HTTPS to HTTP")
```
Label: Y — fix strips more secret headers and refuses downgrades; old test asserted the token is kept   [revised with source diff]

## 75. GHSA-xr7q-jx4m-x55m | Go google.golang.org/grpc | CWE-200 (information exposure)

https://github.com/grpc/grpc-go/commit/ab292411ddc0f3b7a7786754d1fe05264c3021eb

Private tokens could appear in logs if context containing gRPC metadata is logged in github.com/grpc/grpc-go

What the fix changed in the source:
```
--- metadata/metadata.go
- func (md MD) String() string {
- 	var sb strings.Builder
- 	fmt.Fprintf(&sb, "MD{")
- 	for k, v := range md {
- 		if sb.Len() > 3 {
- 			fmt.Fprintf(&sb, ", ")
- 		}
- 		fmt.Fprintf(&sb, "%s=[%s]", k, strings.Join(v, ", "))
- 	}
- 	fmt.Fprintf(&sb, "}")
- 	return sb.String()
- }
```
Removed test lines:
```
metadata/metadata_test.go: {MD{"k1": []string{"v1", "v2"}}, []string{"MD{k1=[v1, v2]}"}},
metadata/metadata_test.go: {MD{"k1": []string{"v1", "v2"}, "k2": []string{}, "k3": []string{"1", "2", "3"}}, []string{"MD{", "k1=[v1, v2]", "k2=[]", "k3=[1, 2, 3]", "}"}},
metadata/metadata_test.go: for _, want := range test.want {
metadata/metadata_test.go: t.Fatalf("Metadata string %q is missing %q", got, want)
```
Added test lines:
```
(none)
```
Label: Y — old test asserted metadata values (tokens) appear in MD.String(), the log leak

## 76. GHSA-67mx-jc2f-jgjm | Go gogs.io/gogs | CWE-78 (input validation / injection)

https://github.com/gogs/gogs/commit/38aff73251cc46ced96dd608dab6190415032a82

OS Command Injection in file editor in Gogs

What the fix changed in the source:
```
--- internal/db/repo_editor.go
- 		strings.Contains(path, ".git"+string(os.PathSeparator)) ||
- 		strings.Contains(path, ".git."+string(os.PathSeparator))
+ 		strings.Contains(path, ".git/") ||
+ 		strings.Contains(path, `.git\`) ||
+ 		strings.Contains(path, ".git./") ||
+ 		strings.Contains(path, `.git.\`)
```
Removed test lines:
```
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git", ""), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git", "hooks", "pre-commit"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".git", "hooks"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join("dir", ".git"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git."), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git.", ""), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".", ".git.", "hooks", "pre-commit"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".git.", "hooks"), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join("dir", ".git."), wantVal: true},
internal/db/repo_editor_test.go: {path: filepath.Join(".gitignore"), wantVal: false},
internal/db/repo_editor_test.go: {path: filepath.Join("dir", ".gitkeep"), wantVal: false},
```
Added test lines:
```
internal/db/repo_editor_test.go: {path: ".git", wantVal: true},
internal/db/repo_editor_test.go: {path: "./.git", wantVal: true},
internal/db/repo_editor_test.go: {path: ".git/hooks/pre-commit", wantVal: true},
internal/db/repo_editor_test.go: {path: ".git/hooks", wantVal: true},
internal/db/repo_editor_test.go: {path: "dir/.git", wantVal: true},
internal/db/repo_editor_test.go: {path: ".gitignore", wantVal: false},
internal/db/repo_editor_test.go: {path: "dir/.gitkeep", wantVal: false},
internal/db/repo_editor_test.go: {path: `.git\`, wantVal: true},
internal/db/repo_editor_test.go: {path: `.git\hooks\pre-commit`, wantVal: true},
internal/db/repo_editor_test.go: {path: `.git\hooks`, wantVal: true},
internal/db/repo_editor_test.go: {path: `dir\.git`, wantVal: true},
internal/db/repo_editor_test.go: {path: `.\.git.`, wantVal: true},
```
Label: N — test paths reformatted; cases added

## 77. GHSA-v23v-6jw2-98fq | Go github.com/docker/docker | CWE-187 (other / unspecified)

https://github.com/moby/moby/commit/ae160b4edddb72ef4bd71f66b975a1a1cc434f00

Authz zero length regression

What the fix changed in the source:
```
--- pkg/authorization/authz.go
- 	if sendBody(ctx.requestURI, r.Header) && r.ContentLength > 0 && r.ContentLength < maxBodySize {
- func sendBody(url string, header http.Header) bool {
- 	if strings.HasSuffix(url, "/auth") {
- 	if strings.ToLower(r.Header.Get("Transfer-Encoding")) == "chunked" {
- 		if 0 == strings.Compare(strings.ToLower(v), "chunked") {
- 	matched, err := regexp.MatchString(`^[^\/]+\/(v\d[\d\.]*\/)?auth.*`, urlPath)
+ 	"net/url"
+ 	"regexp"
+ func isChunked(r *http.Request) bool {
+ 	if strings.ToLower(r.Header.Get("Transfer-Encoding")) == "chunked" {
+ 		return true
+ 	}
+ 	for _, v := range r.TransferEncoding {
+ 		if 0 == strings.Compare(strings.ToLower(v), "chunked") {
+ 			return true
+ 		}
+ 	}
+ 	return false
+ }
+ 	if sendBody(ctx.requestURI, r.Header) && (r.ContentLength > 0 || isChunked(r)) && r.ContentLength < maxBodySize {
+ func isAuthEndpoint(urlPath string) (bool, error) {
+ 	matched, err := regexp.MatchString(`^[^\/]+\/(v\d[\d\.]*\/)?auth.*`, urlPath)
+ 	if err != nil {
+ 		return false, err
+ 	}
+ 	return matched, nil
+ }
+ func sendBody(inURL string, header http.Header) bool {
+ 	u, err := url.Parse(inURL)
+ 	if err != nil {
+ 		return false
```
Removed test lines:
```
pkg/authorization/authz_unix_test.go: if b := sendBody(url, header); b != testcase.expected {
pkg/authorization/authz_unix_test.go: t.Fatalf("Unexpected Content-Type; Expected: %t, Actual: %t", testcase.expected, b)
```
Added test lines:
```
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: expected:    true,
pkg/authorization/authz_unix_test.go: expected:    true,
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: expected:    false,
pkg/authorization/authz_unix_test.go: if testcase.url == "" {
pkg/authorization/authz_unix_test.go: if b := sendBody(testcase.url, header); b != testcase.expected {
pkg/authorization/authz_unix_test.go: t.Fatalf("sendBody failed: url: %s, content-type: %s; Expected: %t, Actual: %t", testcase.url, testcase.contentType, testcase.expected, b)
pkg/authorization/authz_unix_test.go: expected:    false,
```
Label: N — refactor to a table

## 78. GHSA-mh2q-q3fh-2475 | Go go.opentelemetry.io/otel | CWE-400, CWE-770 (resource / DoS / memory)

https://github.com/open-telemetry/opentelemetry-go/commit/aa1894e09e3fe66860c7885cb40f98901b35277f

OpenTelemetry-Go: multi-value `baggage` header extraction causes excessive allocations (remote dos amplification)

What the fix changed in the source:
```
--- baggage/baggage.go
- 	maxMembers               = 180
- 	maxBytesPerMembers       = 4096
- 	errMemberBytes     = errors.New("list-member too large")
- 	if n := len(member); n > maxBytesPerMembers {
- 		return newInvalidMember(), fmt.Errorf("%w: %d", errMemberBytes, n)
- 	}
- 		return Baggage{}, errMemberNumber
- 	bag := Baggage{b}
- 	if n := len(bag.String()); n > maxBytesPerBaggageString {
- 		return Baggage{}, fmt.Errorf("%w: %d", errBaggageBytes, n)
- 	return bag, nil
- 	if n := len(bStr); n > maxBytesPerBaggageString {
- 		return Baggage{}, fmt.Errorf("%w: %d", errBaggageBytes, n)
- 	}
- 			return Baggage{}, err
+ 	maxMembers               = 64
+ 	var truncateErr error
+ 		truncateErr = errors.Join(truncateErr, errMemberNumber)
+ 		for k := range b {
+ 			if len(b) <= maxMembers {
+ 				break
+ 			}
+ 			delete(b, k)
+ 		}
+ 	totalBytes := 0
+ 	first := true
+ 	for k := range b {
+ 		m := Member{
+ 			key:        k,
+ 			value:      b[k].Value,
+ 			properties: fromInternalProperties(b[k].Properties),
+ 		}
+ 		memberSize := len(m.String())
+ 		if !first {
+ 			memberSize++ // comma separator
+ 		}
+ 		if totalBytes+memberSize > maxBytesPerBaggageString {
+ 			truncateErr = errors.Join(truncateErr, fmt.Errorf("%w: %d", errBaggageBytes, totalBytes+memberSize))
+ 			delete(b, k)
+ 			continue
--- internal/errorhandler/errorhandler.go
+ package errorhandler // import "go.opentelemetry.io/otel/internal/errorhandler"
+ import (
+ 	"errors"
+ 	"log"
+ 	"sync"
+ 	"sync/atomic"
+ )
+ type ErrorHandler interface {
+ 	Handle(error)
+ }
+ type ErrDelegator struct {
+ 	delegate atomic.Pointer[ErrorHandler]
+ }
+ var _ ErrorHandler = (*ErrDelegator)(nil)
+ func (d *ErrDelegator) Handle(err error) {
+ 	if eh := d.delegate.Load(); eh != nil {
+ 		(*eh).Handle(err)
+ 		return
```
Removed test lines:
```
internal/global/handler_test.go: t.Error("default handler did not log")
internal/global/handler_test.go: if buf.String() != "" {
internal/global/handler_test.go: t.Error("delegate not set")
internal/global/handler_test.go: t.Error("error not passed to delegate")
internal/global/state_test.go: t.Fatal("Global ErrorHandler should be the default ErrorHandler")
internal/global/state_test.go: if eh.delegate.Load() != nil {
internal/global/state_test.go: t.Fatal("ErrorHandler should not delegate when setting itself")
internal/global/state_test.go: t.Fatal("Global ErrorHandler was not changed")
internal/global/state_test.go: t.Fatal("Wrong ErrorHandler returned")
internal/global/state_test.go: if errDel.delegate.Load() == nil {
internal/global/state_test.go: t.Fatal("The ErrDelegator should have a delegate")
internal/global/state_test.go: assert.NotPanics(t, func() { SetErrorHandler(eh) }, "delegate")
```
Added test lines:
```
baggage/baggage_test.go: assert.Positive(t, b.Len(), "should return partial baggage")
baggage/baggage_test.go: assert.LessOrEqual(t, len(b.String()), maxBytesPerBaggageString, "partial baggage should be within byte limit")
baggage/baggage_test.go: assert.Equal(t, maxMembers, b.Len(), "should return first %d members", maxMembers)
baggage/baggage_test.go: want: baggage.List{
baggage/baggage_test.go: want: func() baggage.List {
baggage/baggage_test.go: want: func() baggage.List {
internal/errorhandler/errorhandler_test.go: t.Error("default handler did not log")
internal/errorhandler/errorhandler_test.go: if buf.String() != "" {
internal/errorhandler/errorhandler_test.go: t.Error("delegate not set")
internal/errorhandler/errorhandler_test.go: t.Error("error not passed to delegate")
internal/errorhandler/errorhandler_test.go: t.Fatal("Global ErrorHandler should be the default ErrorHandler")
internal/errorhandler/errorhandler_test.go: if eh.delegate.Load() != nil {
```
Label: N — tests moved to a new package

## 79. GHSA-m678-f26j-3hrp | PyPI jupyter-core | CWE-250, CWE-269, CWE-427 (authn / authz / session)

https://github.com/jupyter/jupyter_core/commit/1118c8ce01800cb689d51f655f5ccef19516e283

Execution with Unnecessary Privileges in JupyterApp

What the fix changed in the source:
```
--- jupyter_core/application.py
-         path.insert(0, os.getcwd())
```
Removed test lines:
```
jupyter_core/tests/test_application.py: assert app.m == 1, "Loaded config from config dir"
jupyter_core/tests/test_application.py: assert app.n == 2, "Loaded config from CWD"
jupyter_core/tests/test_application.py: with pytest.raises(SyntaxError):
```
Added test lines:
```
jupyter_core/tests/test_application.py: assert app.m == 1, "Loaded config from config dir"
jupyter_core/tests/test_application.py: assert app.n == 0
jupyter_core/tests/test_application.py: assert app.m == 0
jupyter_core/tests/test_application.py: with pytest.raises(SyntaxError):
```
Label: Y — old test asserted config loaded from the current working directory (app.n == 2), the vulnerable behaviour

## 80. GHSA-8h22-6qwx-q4w9 | PyPI ironic | CWE-354 (crypto / protocol / config)

https://github.com/openstack/ironic/commit/2127cc4c93770778457fde0582c1bba258c67e02

OpenStack Ironic fails to verify checksums of supplied image_source URLs

What the fix changed in the source:
```
--- ironic/common/checksum_utils.py
+ import os
+ import re
+ import time
+ from urllib import parse as urlparse
+ from oslo_log import log as logging
+ from oslo_utils import fileutils
+ from ironic.common import exception
+ from ironic.common.i18n import _
+ from ironic.common import image_service
+ from ironic.conf import CONF
+ LOG = logging.getLogger(__name__)
+ MD5_MATCH = r"^([a-fA-F\d]{32})\s"  # MD5 at beginning of line
+ MD5_MATCH_END = r"\s([a-fA-F\d]{32})$"  # MD5 at end of line
+ MD5_MATCH_ONLY = r"^([a-fA-F\d]{32})$"  # MD5 only
+ SHA256_MATCH = r"^([a-fA-F\d]{64})\s"  # SHA256 at beginning of line
+ SHA256_MATCH_END = r"\s([a-fA-F\d]{64})$"  # SHA256 at end of line
+ SHA256_MATCH_ONLY = r"^([a-fA-F\d]{64})$"  # SHA256 only
+ SHA512_MATCH = r"^([a-fA-F\d]{128})\s"  # SHA512 at beginning of line
+ SHA512_MATCH_END = r"\s([a-fA-F\d]{128})$"  # SHA512 at end of line
+ SHA512_MATCH_ONLY = r"^([a-fA-F\d]{128})$"  # SHA512 only
+ FILENAME_MATCH_END = r"\s[*]?{filename}$"  # Filename binary/text end of line
+ FILENAME_MATCH_PARENTHESES = r"\s\({filename}\)\s"  # CentOS images
+ CHECKSUM_MATCHERS = (MD5_MATCH, MD5_MATCH_END, SHA256_MATCH, SHA256_MATCH_END,
+                      SHA512_MATCH, SHA512_MATCH_END)
+ CHECKSUM_ONLY_MATCHERS = (MD5_MATCH_ONLY, SHA256_MATCH_ONLY, SHA512_MATCH_ONLY)
--- ironic/common/exception.py
+ class ImageChecksumError(InvalidImage):
+     _msg_fmt = _("The supplied image checksum is invalid or does not match.")
+ class ImageChecksumAlgorithmFailure(InvalidImage):
+     _msg_fmt = _("The requested image checksum algorithm cannot be loaded.")
+ class ImageChecksumURLNotSupported(InvalidImage):
+     _msg_fmt = _("Use of remote checksum files is not supported.")
+ class ImageChecksumFileReadFailure(InvalidImage):
+     _msg_fmt = _("Failed to read the file from local storage "
+                  "to perform a checksum operation.")
+     code = http_client.SERVICE_UNAVAILABLE
--- ironic/common/image_service.py
+     @staticmethod
+     def get(image_href):
+         :param image_href: Image reference.
+         :raises: exception.ImageRefValidationFailed if GET request returned
+             response code not equal to 200.
+         :raises: exception.ImageDownloadFailed if:
+         try:
+             verify = strutils.bool_from_string(CONF.webserver_verify_ca,
+                                                strict=True)
+         except ValueError:
+             verify = CONF.webserver_verify_ca
+         try:
+             auth = HttpImageService.gen_auth_from_conf_user_pass(image_href)
+             response = requests.get(image_href, stream=False, verify=verify,
+                                     timeout=CONF.webserver_connection_timeout,
+                                     auth=auth)
+             if response.status_code != http_client.OK:
+                 raise exception.ImageRefValidationFailed(
+                     image_href=image_href,
+                     reason=_("Got HTTP code %s instead of 200 in response "
+                              "to GET request.") % response.status_code)
+             return response.text
```
Removed test lines:
```
ironic/tests/unit/drivers/modules/test_deploy_utils.py: mock_cache.fetch_image.assert_called_once_with('uuid', 'path',
```
Added test lines:
```
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path')
ironic/tests/unit/common/test_checksum_utils.py: self.assertRaises(exception.ImageChecksumError,
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: self.assertRaises(exception.ImageChecksumAlgorithmFailure,
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: self.assertRaises(exception.ImageChecksumFileReadFailure,
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: mock_compute.assert_called_once_with('path', 'algo')
ironic/tests/unit/common/test_checksum_utils.py: self.assertFalse(checksum_utils.is_checksum_url('f00'))
ironic/tests/unit/common/test_checksum_utils.py: self.assertFalse(checksum_utils.is_checksum_url('file://foo'))
```
Label: N — mock expectation refactored; checksum tests added

