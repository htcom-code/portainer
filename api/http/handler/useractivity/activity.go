package useractivity

import (
	"net/http"
	"strconv"
	"time"

	"github.com/portainer/portainer/api/audit"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type activityLogsResponse struct {
	Logs []audit.ActivityLog `json:"logs"`
	// TotalCount is the number of logs that match, on all pages
	TotalCount int `json:"totalCount" example:"42"`
}

// @id ActivityLogsList
// @summary List activity logs
// @description List the requests that changed something, opened a console or handed out files, all MCP tool calls, and the automatic redeployments of stacks.
// @description **Access policy**: administrator
// @tags useractivity
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param offset query int false "Number of logs to skip"
// @param limit query int false "Size of a page, 0 for all"
// @param sortBy query string false "Field to sort by" Enums(Timestamp, Username, Context, Action, Status, Source, Origin)
// @param sortDesc query bool false "Sort in descending order"
// @param keyword query string false "Text to search in the username, environment, action, values, API key name, tool and origin"
// @param after query int false "Only logs from this Unix time on"
// @param before query int false "Only logs up to this Unix time"
// @success 200 {object} activityLogsResponse "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /useractivity/logs [get]
func (handler *Handler) activityLogs(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	logs, total, httpErr := handler.findActivity(r)
	if httpErr != nil {
		return httpErr
	}

	return response.JSON(w, activityLogsResponse{Logs: logs, TotalCount: total})
}

// @id ActivityLogsCSV
// @summary Download activity logs as CSV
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
// @router /useractivity/logs.csv [get]
func (handler *Handler) activityLogsCSV(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	logs, _, httpErr := handler.findActivity(r)
	if httpErr != nil {
		return httpErr
	}

	rows := [][]string{{"Time", "User", "Environment", "Action", "Values", "Status", "Source", "API key", "Tool", "Origin"}}
	for _, entry := range logs {
		rows = append(rows, []string{
			time.Unix(entry.Timestamp, 0).UTC().Format(time.RFC3339),
			csvText(entry.Username),
			csvText(entry.Context),
			csvText(entry.Action),
			csvText(entry.Values),
			strconv.Itoa(entry.Status),
			string(entry.Channel),
			csvText(entry.APIKeyName),
			csvText(entry.Tool),
			csvText(entry.Origin),
		})
	}

	writeCSV(w, "activity-logs.csv", rows)

	return nil
}

func (handler *Handler) findActivity(r *http.Request) ([]audit.ActivityLog, int, *httperror.HandlerError) {
	query, err := parseQuery(r)
	if err != nil {
		return nil, 0, httperror.BadRequest("Invalid query parameters", err)
	}

	logs, total, err := handler.auditService.ActivityLogs(audit.ActivityLogQuery{
		After:    query.After,
		Before:   query.Before,
		Keyword:  query.Keyword,
		SortBy:   query.SortBy,
		SortDesc: query.SortDesc,
		Offset:   query.Offset,
		Limit:    query.Limit,
	})
	if err != nil {
		return nil, 0, httperror.InternalServerError("Unable to retrieve the activity logs", err)
	}

	return logs, total, nil
}
