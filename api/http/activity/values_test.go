package activity

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"

	"github.com/stretchr/testify/require"
)

func TestDescribe(t *testing.T) {
	t.Parallel()

	f := func(body, expected string) {
		t.Helper()
		require.Equal(t, expected, describe([]byte(body)))
	}

	f(`{"Name":"web","Replicas":3,"Prune":true,"Webhook":null,"Logo":""}`, `{"Logo":"","Name":"web","Prune":true,"Replicas":3,"Webhook":null}`)
	f(`{"stackFileContent":"services: {}","unknown":"text"}`, `{"stackFileContent":"***","unknown":"***"}`)

	// Everything in these fields
	f(`{"Password":"a","apiKey":1,"PIN":1234,"ClientSecret":{"name":"x"}}`, `{"ClientSecret":"***","PIN":"***","Password":"***","apiKey":"***"}`)
	f(`{"env":[{"name":"DB","value":"x"}],"Env":["A=b"]}`, `{"Env":"***","env":"***"}`)
	f(`{"kind":"Secret","data":{"name":"eA==","n":1},"stringData":{"name":"x"}}`, `{"data":"***","kind":"Secret","stringData":"***"}`)

	// Lists and nesting
	f(`{"HostConfig":{"Binds":["/etc:/etc"],"Memory":12345678901234567890}}`, `{"HostConfig":{"Binds":["***"],"Memory":12345678901234567890}}`)
	f(`["a",1]`, `["***",1]`)
	f(`{"ids":[`+strings.Repeat("1,", 30)+`1]}`, `{"ids":[`+strings.Repeat("1,", maxElements)+`"..."]}`)
	f(`"text"`, `"***"`)

	f(``, ``)
	f(`password=secret`, ``)
	f(`{"a":`, ``)
}

func TestReadBody(t *testing.T) {
	t.Parallel()

	f := func(contentType, body string, length int64, expected string) {
		t.Helper()

		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.ContentLength = length

		require.Equal(t, expected, string(readBody(r)))

		// The handler gets all of it
		rest, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, body, string(rest))
	}

	f("application/json", `{}`, 2, `{}`)
	f("application/json; charset=utf-8", `{}`, 2, `{}`)
	f("application/merge-patch+json", `{}`, 2, `{}`)
	f("", `{}`, 2, `{}`)
	f("application/x-tar", `{}`, 2, ``)
	f("multipart/form-data; boundary=x", `{}`, 2, ``)
	f("application/json", `{}`, -1, ``)

	large := strings.Repeat(" ", maxBodySize+1)
	f("application/json", large, int64(len(large)), ``)
}

func TestRecord_ValuesOnlyWhenSet(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, false)
	service, err := audit.Open(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	h := Record(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		audit.SetActor(r.Context(), user())

		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"Name":"web","Password":"hunter2"}` {
			t.Errorf("unexpected body %q, %v", body, err)
		}
	}), service, store, nil)

	call := func() string {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/api/x", strings.NewReader(`{"Name":"web","Password":"hunter2"}`)))

		logs, _, err := service.ActivityLogs(audit.ActivityLogQuery{SortDesc: true})
		require.NoError(t, err)

		return logs[0].Values
	}

	require.Empty(t, call())

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		settings.RecordActivityValues = true

		return tx.Settings().UpdateSettings(settings)
	}))

	require.JSONEq(t, `{"Name":"web","Password":"***"}`, call())
}
