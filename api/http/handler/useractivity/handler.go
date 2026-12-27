package useractivity

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/http/security"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"

	"github.com/gorilla/mux"
	"github.com/rs/zerolog/log"
)

// Handler serves the audit records. They can only be read.
type Handler struct {
	*mux.Router
	auditService *audit.Service
}

type authLogsResponse struct {
	Logs []audit.AuthLog `json:"logs"`
	// TotalCount is the number of logs that match, on all pages
	TotalCount int `json:"totalCount" example:"42"`
}

// NewHandler creates a handler to read the audit records.
func NewHandler(bouncer security.BouncerService, auditService *audit.Service) *Handler {
	h := &Handler{
		Router:       mux.NewRouter(),
		auditService: auditService,
	}

	h.Handle("/useractivity/authlogs",
		bouncer.AdminAccess(httperror.LoggerHandler(h.authLogs))).Methods(http.MethodGet)
	h.Handle("/useractivity/authlogs.csv",
		bouncer.AdminAccess(httperror.LoggerHandler(h.authLogsCSV))).Methods(http.MethodGet)

	h.Handle("/useractivity/logs",
		bouncer.AdminAccess(httperror.LoggerHandler(h.activityLogs))).Methods(http.MethodGet)
	h.Handle("/useractivity/logs.csv",
		bouncer.AdminAccess(httperror.LoggerHandler(h.activityLogsCSV))).Methods(http.MethodGet)

	return h
}

// @id AuthLogsList
// @summary List authentication logs
// @description List sign-ins, failed sign-ins and sign-outs.
// @description **Access policy**: administrator
// @tags useractivity
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param offset query int false "Number of logs to skip"
// @param limit query int false "Size of a page, 0 for all"
// @param sortBy query string false "Field to sort by" Enums(Timestamp, Username, Origin, Context, Type)
// @param sortDesc query bool false "Sort in descending order"
// @param keyword query string false "Text to search in the username and the origin"
// @param after query int false "Only logs from this Unix time on"
// @param before query int false "Only logs up to this Unix time"
// @param types query []int false "Only these types"
// @param contexts query []int false "Only these sign-in methods"
// @success 200 {object} authLogsResponse "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /useractivity/authlogs [get]
func (handler *Handler) authLogs(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	logs, total, httpErr := handler.find(r)
	if httpErr != nil {
		return httpErr
	}

	return response.JSON(w, authLogsResponse{Logs: logs, TotalCount: total})
}

// @id AuthLogsCSV
// @summary Download authentication logs as CSV
// @description Takes the same parameters as the list.
// @description **Access policy**: administrator
// @tags useractivity
// @security ApiKeyAuth
// @security jwt
// @produce text/csv
// @success 200 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /useractivity/authlogs.csv [get]
func (handler *Handler) authLogsCSV(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	logs, _, httpErr := handler.find(r)
	if httpErr != nil {
		return httpErr
	}

	rows := [][]string{{"Time", "Origin", "Context", "User", "Result"}}
	for _, entry := range logs {
		rows = append(rows, []string{
			time.Unix(entry.Timestamp, 0).UTC().Format(time.RFC3339),
			csvText(entry.Origin),
			contextName(entry.Context),
			csvText(entry.Username),
			eventName(entry.Type),
		})
	}

	writeCSV(w, "authentication-logs.csv", rows)

	return nil
}

func writeCSV(w http.ResponseWriter, filename string, rows [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)

	// The status is already sent, so an error can only be logged
	if err := csv.NewWriter(w).WriteAll(rows); err != nil {
		log.Warn().Err(err).Str("filename", filename).Msg("failed to send the logs")
	}
}

func (handler *Handler) find(r *http.Request) ([]audit.AuthLog, int, *httperror.HandlerError) {
	query, err := parseQuery(r)
	if err != nil {
		return nil, 0, httperror.BadRequest("Invalid query parameters", err)
	}

	logs, total, err := handler.auditService.AuthLogs(query)
	if err != nil {
		return nil, 0, httperror.InternalServerError("Unable to retrieve the authentication logs", err)
	}

	return logs, total, nil
}

func parseQuery(r *http.Request) (audit.AuthLogQuery, error) {
	var query audit.AuthLogQuery

	numbers := make(map[string]int)
	for _, name := range []string{"offset", "limit", "after", "before"} {
		value, err := request.RetrieveNumericQueryParameter(r, name, true)
		if err != nil {
			return query, err
		}

		numbers[name] = value
	}

	sortDesc, err := request.RetrieveBooleanQueryParameter(r, "sortDesc", true)
	if err != nil {
		return query, err
	}

	types, err := request.RetrieveNumberArrayQueryParameter[audit.AuthEvent](r, "types")
	if err != nil {
		return query, err
	}

	contexts, err := request.RetrieveNumberArrayQueryParameter[portainer.AuthenticationMethod](r, "contexts")
	if err != nil {
		return query, err
	}

	keyword, _ := request.RetrieveQueryParameter(r, "keyword", true)
	sortBy, _ := request.RetrieveQueryParameter(r, "sortBy", true)

	return audit.AuthLogQuery{
		After:    int64(numbers["after"]),
		Before:   int64(numbers["before"]),
		Keyword:  keyword,
		Types:    types,
		Contexts: contexts,
		SortBy:   sortBy,
		SortDesc: sortDesc,
		Offset:   numbers["offset"],
		Limit:    numbers["limit"],
	}, nil
}

// csvText keeps a spreadsheet from running text as a formula. A user name can come
// from an identity provider.
func csvText(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}

	return value
}

func contextName(method portainer.AuthenticationMethod) string {
	switch method {
	case portainer.AuthenticationInternal:
		return "Internal"
	case portainer.AuthenticationLDAP:
		return "LDAP"
	case portainer.AuthenticationOAuth:
		return "OAuth"
	case 0:
		return ""
	default:
		return strconv.Itoa(int(method))
	}
}

func eventName(event audit.AuthEvent) string {
	switch event {
	case audit.AuthSuccess:
		return "Authentication success"
	case audit.AuthFailure:
		return "Authentication failure"
	case audit.Logout:
		return "Logout"
	default:
		return strconv.Itoa(int(event))
	}
}
