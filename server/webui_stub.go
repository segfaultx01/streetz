//go:build !embedui

package server

import "net/http"

func (s *Server) webuiHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Frontend is not embedded in this binary (use next dev for development; build with -tags embedui for release)", http.StatusNotFound)
	})
}
