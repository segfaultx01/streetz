package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) taskAssetMapping(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if s.m.pg == nil || s.chatAgentRef() == nil {
		writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
		return
	}
	if agentInfo, err := s.m.pg.GetAgentByKey("asset_mapper"); err != nil || agentInfo == nil || !agentInfo.Enabled {
		writeErr(w, http.StatusServiceUnavailable, "Network topology mapping Agent is not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	message := fmt.Sprintf(`Please re-map the network topology of Task #%d and output two independent results in the same Session.

The three-tier zone structure is a hard constraint for this Task's topology, not optional formatting:
- internet (Internet zone): public root domains, subdomains, public IPs, and external entry points.
- boundary (Boundary zone): externally exposed services, gateways, web apps, or endpoints; place in this tier only when public host/URL evidence exists.
- internal (Internal zone): private IPs, loopback/link-local addresses, and the business apps, endpoints, and databases hosted on them.
The zone/zone_reason fields in the node summary are the authoritative classification computed by the backend from real addresses and asset evidence; do not override a zone based solely on kind. Mark as "unconfirmed" when zone is missing or evidence is insufficient, and never fabricate cross-zone connections.

The output must strictly use the two top-level headings below and must not merge them into one:
## Asset Relationship Results
- Use only real asset data from the current task and its directly linked tasks, preserving the hierarchy and ownership relationships from the asset repository.
- This section explains the asset relationship graph; do not claim that this Agent modified asset relationships, and do not add assets absent from the summary.

## Network Topology Results
- Organize only the three-tier network relationships (Internet entry points, boundary services, and internal business services) and specify the zone of each node.
- Show only connections backed by real asset evidence; label database nodes with their identifiable database type.

Both results must use only real asset data from the current task and its directly linked tasks; do not probe targets, do not modify the asset repository, and do not describe unverified connections as confirmed paths.`, taskID)
	if as := s.m.Assets(); as != nil {
		if graph, err := as.BuildCoverageGraph(taskID, t.ExpID); err == nil {
			type nodeSample struct {
				Key, Kind, Label, Domain, IP, Zone, ZoneReason string
				Port                                           int
				Tested, InScope                                bool
			}
			counts := map[string]int{}
			sample := make([]nodeSample, 0, 60)
			for _, node := range graph.Nodes {
				counts[node.Kind]++
				if len(sample) < 60 {
					sample = append(sample, nodeSample{
						Key: node.Key, Kind: node.Kind, Label: node.Label, Domain: node.Domain,
						IP: node.IP, Port: node.Port, Tested: node.Tested, InScope: node.InScope,
						Zone: node.Zone, ZoneReason: node.ZoneReason,
					})
				}
			}
			edges := graph.Edges
			truncatedEdges := len(edges) > 80
			if truncatedEdges {
				edges = edges[:80]
			}
			snapshot, _ := json.Marshal(map[string]any{
				"nodes_total": len(graph.Nodes), "edges_total": len(graph.Edges),
				"counts_by_kind": counts, "node_sample": sample, "edge_sample": edges,
				"truncated": len(graph.Nodes) > len(sample) || truncatedEdges,
			})
			message += "\n\nBelow is the real task asset graph summary just read by the page; interpret strictly based on this summary and the task scope to avoid mistaking global assets for task assets. Do not enumerate unlisted nodes:\n" + string(snapshot)
		}
	}
	title := fmt.Sprintf("Asset & Network Mapping - Task #%d", taskID)
	conversation, err := s.m.pg.CreateConversation("asset_mapper", title, nil)
	if err != nil || conversation == nil {
		writeErr(w, http.StatusInternalServerError, "Failed to create topology mapping session")
		return
	}
	if _, err := s.m.pg.AppendConvActivity(conversation.ID, db.Activity{
		Worker: "asset_mapper", Kind: "user", Summary: title, Detail: message,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to write topology mapping session")
		return
	}
	busyKey := s.convBusyKey(conversation.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversation(conversation, message, busyKey, message)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "accepted", "agent_key": "asset_mapper", "conversation_id": conversation.ID,
	})
}

func (s *Server) taskAssetMappingStatus(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	conversations, err := s.m.pg.ListConversations()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	title := fmt.Sprintf("Asset & Network Mapping - Task #%s", t.ID)
	legacyTitle := fmt.Sprintf("Asset Mapping - Task #%s", t.ID)
	for _, conversation := range conversations {
		if conversation.AgentKey != "asset_mapper" || (conversation.Title != title && conversation.Title != legacyTitle) {
			continue
		}
		busyKey := s.convBusyKey(conversation.ID)
		s.chatMu.Lock()
		running := s.chatBusy[busyKey]
		s.chatMu.Unlock()
		if running {
			writeJSON(w, http.StatusOK, map[string]any{"running": true, "conversation_id": conversation.ID})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"running": false})
}
