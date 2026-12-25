package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"

	"github.com/rkojedzinszky/reprepro-uploader/pkg/claims"
	"github.com/rkojedzinszky/reprepro-uploader/pkg/reaper"
	"github.com/rkojedzinszky/reprepro-uploader/pkg/token"
)

const (
	httpAuthorization        = "Authorization"
	httpContentEncoding      = "Content-Encoding"
	maxAuthorizationHeaderSz = 8 * 1024
)

type server struct {
	decoder      token.Decoder
	repreproPath string
	reaper       *reaper.Reaper
}

func extractToken(r *http.Request) string {
	authorization := r.Header.Get(httpAuthorization)
	if len(authorization) == 0 || len(authorization) > maxAuthorizationHeaderSz {
		return ""
	}

	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || token == "" {
		return ""
	}

	if strings.ContainsAny(token, " \t\r\n") {
		return ""
	}

	return token
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	claims := &claims.Claims{}

	if err := s.decoder.Decode(extractToken(r), claims); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if r.Method == "GET" {
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.Method != "PUT" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	cmd := exec.Command("upload.sh")
	cmd.Dir = s.repreproPath

	if r.Header.Get(httpContentEncoding) == "gzip" {
		gzipreader, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		defer gzipreader.Close()
		cmd.Stdin = gzipreader
	} else {
		cmd.Stdin = r.Body
	}

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	cmd.Env = append(cmd.Env, fmt.Sprintf("REPREPRO_REPOS=%s", strings.Join(claims.Distributions, " ")))

	s.reaper.Lock()
	defer s.reaper.Unlock()

	if err := cmd.Run(); err != nil {
		log.Print("E: ", err)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write(stderr.Bytes())
		return
	}

	w.WriteHeader(http.StatusAccepted)
	w.Write(stdout.Bytes())
}
