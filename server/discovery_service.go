// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// DiscoveryService implements the Discovery Service Set
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5
type DiscoveryService struct {
	srv *Server
}

// FindServers implements the OPC UA FindServers service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.2
func (s *DiscoveryService) FindServers(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.FindServersRequest](r)
	if err != nil {
		return nil, err
	}

	// The server itself, followed by the servers registered with it if it
	// is a Local Discovery Server.
	response := &ua.FindServersResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Servers:        s.srv.disc.findServers(req),
	}

	return response, nil
}

// FindServersOnNetwork implements the OPC UA FindServersOnNetwork service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.3
func (s *DiscoveryService) FindServersOnNetwork(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.FindServersOnNetworkRequest](r)
	if err != nil {
		return nil, err
	}
	// The service belongs to the multicast extension (WithMulticastDiscovery).
	if !s.srv.cfg.multicast.enabled {
		return serviceUnsupported(req.RequestHeader), nil
	}
	resetTime, servers := s.srv.disc.findServersOnNetwork(req)
	return &ua.FindServersOnNetworkResponse{
		ResponseHeader:       responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		LastCounterResetTime: resetTime,
		Servers:              servers,
	}, nil
}

// GetEndpoints implements the OPC UA GetEndpoints service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.4
func (s *DiscoveryService) GetEndpoints(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Info("handling GetEndpoints request")

	req, err := safeReq[*ua.GetEndpointsRequest](r)
	if err != nil {
		return nil, err
	}

	// The endpoints of the requested URL, or all of them when none is
	// (Part 4 §5.5.4): the same list CreateSession returns for that URL,
	// then those of the requested Transport Profiles.
	response := &ua.GetEndpointsResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Endpoints:      endpointsForProfiles(endpointsForURL(s.srv.Endpoints(), req.EndpointURL), req.ProfileURIs),
	}

	return response, nil
}

// RegisterServer implements the OPC UA RegisterServer service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.5
func (s *DiscoveryService) RegisterServer(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.RegisterServerRequest](r)
	if err != nil {
		return nil, err
	}
	// Only a Local Discovery Server (WithLocalDiscoveryServer) accepts
	// registrations.
	status, _ := s.srv.disc.register(sc, req.Server, nil)
	s.logRegistration(req.RequestHeader, req.Server, status)
	if status != ua.StatusOK {
		return &ua.ServiceFault{ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, status)}, nil
	}
	return &ua.RegisterServerResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
	}, nil
}

// logRegistration logs a RegisterServer or RegisterServer2 that failed: the
// Service "shall generate audit entries for all new registrations and for
// failed Service invocations. These audit entries shall include the Server
// URI, Server names, Discovery URIs and isOnline status" (Part 4 §6.5.4).
// There is no EventType for them, so they are log entries (§6.5.1), with the
// audit record id (§6.5.2). New registrations and the end of one are logged
// where they happen (discoveryManager.register).
func (s *DiscoveryService) logRegistration(hdr *ua.RequestHeader, rs *ua.RegisteredServer, st ua.StatusCode) {
	if st == ua.StatusOK {
		return
	}
	s.srv.cfg.logger.Warn("server registration refused",
		append(registrationEntry(rs), "status", st, "audit_entry_id", auditEntryOf(hdr))...)
}

// registrationEntry returns the attributes of the audit entry of rs. A client
// need not prove who it is for a registration that fails, so its strings are
// cut and its lists too.
func registrationEntry(rs *ua.RegisteredServer) []any {
	if rs == nil {
		return nil
	}
	const maxLen = 1024
	cut := func(s string) string { return s[:min(len(s), maxLen)] }
	var names, urls []string
	for _, n := range rs.ServerNames[:min(len(rs.ServerNames), maxDiscoveryURLs)] {
		if n != nil {
			names = append(names, cut(n.Text))
		}
	}
	for _, u := range rs.DiscoveryURLs[:min(len(rs.DiscoveryURLs), maxDiscoveryURLs)] {
		urls = append(urls, cut(u))
	}
	return []any{"server_uri", cut(rs.ServerURI), "server_names", names,
		"discovery_urls", urls, "is_online", rs.IsOnline}
}

// RegisterServer2 implements the OPC UA RegisterServer2 service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.6
func (s *DiscoveryService) RegisterServer2(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.RegisterServer2Request](r)
	if err != nil {
		return nil, err
	}
	status, results := s.srv.disc.register(sc, req.Server, req.DiscoveryConfiguration)
	s.logRegistration(req.RequestHeader, req.Server, status)
	if status != ua.StatusOK {
		return &ua.ServiceFault{ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, status)}, nil
	}
	return &ua.RegisterServer2Response{
		ResponseHeader:       responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		ConfigurationResults: results,
	}, nil
}
