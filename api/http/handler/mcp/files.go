package mcp

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/segmentio/encoding/json"
)

const (
	formatText   = "text"
	formatBase64 = "base64"
	formatFiles  = "files"

	tarMediaType = "application/x-tar"
)

var responseFormats = []string{formatText, formatBase64, formatFiles}

// binaryMediaTypes are the types of responses that are of no use as text.
var binaryMediaTypes = []string{tarMediaType, "application/gzip", "application/x-gzip", "application/zip"}

func responseFormat(value json.RawMessage) (string, error) {
	if isAbsent(value) {
		return formatText, nil
	}

	format := scalarText(value)
	if !slices.Contains(responseFormats, format) {
		return "", fmt.Errorf("response_format must be one of: %s", strings.Join(responseFormats, ", "))
	}

	return format, nil
}

// proxyBody returns the body of a proxy call and the media type to send it
// with when the caller names none.
func proxyBody(arguments map[string]json.RawMessage) ([]byte, string, error) {
	given := 0

	for _, name := range []string{"body", "body_base64", "files"} {
		if !isAbsent(arguments[name]) {
			given++
		}
	}

	switch {
	case given > 1:
		return nil, "", errors.New("give only one of body, body_base64 and files")
	case !isAbsent(arguments["body_base64"]):
		content, err := decodeBase64(scalarText(arguments["body_base64"]))
		if err != nil {
			return nil, "", fmt.Errorf("body_base64 is not valid base64: %w", err)
		}

		if len(content) > 262 && string(content[257:262]) == "ustar" {
			return content, tarMediaType, nil
		}

		return content, http.DetectContentType(content), nil
	case !isAbsent(arguments["files"]):
		content, err := packFiles(arguments["files"])

		return content, tarMediaType, err
	default:
		content, err := coerceProxyBody(arguments["body"])

		return content, jsonMediaType, err
	}
}

type file struct {
	Path          string          `json:"path"`
	Content       json.RawMessage `json:"content,omitempty"`
	ContentBase64 json.RawMessage `json:"content_base64,omitempty"`
	Mode          json.RawMessage `json:"mode,omitempty"`
}

// packFiles makes the tar archive that the Docker API takes files in.
func packFiles(value json.RawMessage) ([]byte, error) {
	// Some clients send structured arguments as a string.
	var encoded string
	if err := json.Unmarshal(value, &encoded); err == nil {
		value = json.RawMessage(encoded)
	}

	var files []file
	if err := json.Unmarshal(value, &files); err != nil {
		return nil, fmt.Errorf("files must be a list of objects with path and content or content_base64: %w", err)
	}

	if len(files) == 0 {
		return nil, errors.New("files is empty")
	}

	var archive bytes.Buffer

	writer := tar.NewWriter(&archive)

	for _, f := range files {
		name := strings.TrimPrefix(path.Clean("/"+f.Path), "/")
		if name == "" {
			return nil, errors.New("every file needs a path")
		}

		content, err := fileContent("content", f.Content, f.ContentBase64)
		if err != nil {
			return nil, fmt.Errorf("file %s: %w", name, err)
		}

		mode := int64(0o644)
		if !isAbsent(f.Mode) {
			if mode, err = strconv.ParseInt(scalarText(f.Mode), 8, 32); err != nil {
				return nil, fmt.Errorf("file %s: mode must be octal, e.g. 0755", name)
			}
		}

		if err := writer.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(content)), ModTime: time.Now()}); err != nil {
			return nil, fmt.Errorf("file %s: %w", name, err)
		}

		if _, err := writer.Write(content); err != nil {
			return nil, fmt.Errorf("file %s: %w", name, err)
		}
	}

	if err := writer.Close(); err != nil {
		return nil, err
	}

	return archive.Bytes(), nil
}

// unpackFiles lists the entries of a tar archive with their content.
func unpackFiles(archive []byte) ([]byte, error) {
	type entry struct {
		Path          string  `json:"path"`
		Size          int64   `json:"size"`
		Mode          string  `json:"mode"`
		Content       *string `json:"content,omitempty"`
		ContentBase64 *string `json:"content_base64,omitempty"`
		Link          string  `json:"link,omitempty"`
	}

	entries := []entry{}
	reader := tar.NewReader(bytes.NewReader(archive))

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return json.Marshal(entries)
		}

		if err != nil {
			return nil, fmt.Errorf("the response is not a tar archive: %w", err)
		}

		e := entry{Path: header.Name, Size: header.Size, Mode: "0" + strconv.FormatInt(header.Mode&0o7777, 8), Link: header.Linkname}

		if header.Typeflag == tar.TypeReg {
			content, err := io.ReadAll(reader)
			if err != nil {
				return nil, fmt.Errorf("unable to read %s from the archive: %w", header.Name, err)
			}

			text := string(content)

			if utf8.ValidString(text) && !strings.ContainsRune(text, 0) {
				e.Content = &text
			} else {
				text = base64.StdEncoding.EncodeToString(content)
				e.ContentBase64 = &text
			}
		}

		entries = append(entries, e)
	}
}

// isBinary reports whether a response is a file rather than text. The logs of
// a container are not: their frame headers hold bytes that are not text, but
// what is in the frames is.
func isBinary(resp *inprocess.Response) bool {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if slices.Contains(binaryMediaTypes, mediaType) {
		return true
	}

	disposition, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))

	return disposition == "attachment" && !utf8.Valid(resp.Body)
}

// binaryText returns a binary response in the form that was asked for. There is
// no use in the beginning of a file, so one that does not fit is not returned.
func binaryText(resp *inprocess.Response, format string, limit int) (string, error) {
	if resp.Partial {
		return "", fmt.Errorf("the file is larger than %d MiB and cannot be returned by a tool; %s", MaxResponseBytes>>20, downloadDirectly)
	}

	if format == formatFiles {
		content, err := unpackFiles(resp.Body)

		return string(content), err
	}

	size := base64.StdEncoding.EncodedLen(len(resp.Body))
	if size > limit {
		return "", fmt.Errorf("the response is a file of %d bytes, %d characters as base64, which is more than the limit of %d characters for a response; %s", len(resp.Body), size, limit, downloadDirectly)
	}

	return base64.StdEncoding.EncodeToString(resp.Body), nil
}

const downloadDirectly = "download it from the same path of the Portainer API with an API key, outside of the MCP client"
