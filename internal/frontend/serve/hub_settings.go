package serve

import "net/http"

func (s *Server) registerMachineSettingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /usage", s.usage)
	mux.HandleFunc("GET /usage/upload", s.uploadUsage)
	mux.HandleFunc("GET /models", s.models)
	mux.HandleFunc("GET /memory", s.memories)
	mux.HandleFunc("POST /memory/forget", s.forgetMemory)
	mux.HandleFunc("POST /memory/save", s.saveMemory)
	mux.HandleFunc("POST /memory/confirm", s.confirmMemory)
	mux.HandleFunc("GET /memory/proactive", s.memoryProactive)
	mux.HandleFunc("POST /memory/proactive", s.saveMemoryProactive)
	mux.HandleFunc("GET /memory/suggestions", s.memorySuggestions)
	mux.HandleFunc("POST /memory/suggestions/accept", s.acceptMemorySuggestion)
	mux.HandleFunc("POST /memory/suggestions/dismiss", s.dismissMemorySuggestion)
	mux.HandleFunc("GET /memory/revisions", s.memoryRevisions)
	mux.HandleFunc("POST /memory/restore", s.restoreMemory)
	mux.HandleFunc("GET /network", s.network)
	mux.HandleFunc("POST /network", s.saveNetwork)
	mux.HandleFunc("POST /network/diagnose", s.diagnoseNetwork)
	mux.HandleFunc("POST /default-model", s.setDefaultModel)
}
