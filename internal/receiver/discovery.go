package receiver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

var multicastAddr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 167), Port: 53317}

// RunDiscovery announces this device on the LAN by UDP multicast and answers
// the announcements of other devices by registering with them, which is what
// makes the Pi show up in their device list. It returns when ctx is done.
func (s *Server) RunDiscovery(ctx context.Context) error {
	conn, err := net.ListenMulticastUDP("udp4", nil, multicastAddr)
	if err != nil {
		return fmt.Errorf("join multicast group: %w", err)
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	s.announce()
	go func() {
		t := time.NewTicker(2 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.announce()
			}
		}
	}()

	var mu sync.Mutex
	lastReply := map[string]time.Time{}
	buf := make([]byte, 8192)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		var peer DeviceInfo
		if json.Unmarshal(buf[:n], &peer) != nil || !peer.Announce || peer.Fingerprint == s.fingerprint {
			continue
		}
		if !isLAN(src.IP.String()) || peer.Port < 1024 || peer.Port > 65535 {
			continue
		}
		// at most one reply per peer every 5 seconds
		mu.Lock()
		if time.Since(lastReply[src.IP.String()]) < 5*time.Second {
			mu.Unlock()
			continue
		}
		lastReply[src.IP.String()] = time.Now()
		mu.Unlock()
		go s.registerWith(src.IP, peer)
	}
}

func (s *Server) announce() {
	info := s.info()
	info.Announce = true
	b, _ := json.Marshal(info)
	conn, err := net.DialUDP("udp4", nil, multicastAddr)
	if err != nil {
		s.log.Warn("announce", "err", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write(b); err != nil {
		s.log.Warn("announce", "err", err)
	}
}

// registerWith tells a device that announced itself that we exist, over HTTP(S).
func (s *Server) registerWith(ip net.IP, peer DeviceInfo) {
	scheme := "https"
	if peer.Protocol == "http" {
		scheme = "http"
	}
	body, _ := json.Marshal(s.info())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			// LocalSend devices use self-signed certificates and identify
			// each other by fingerprint, not by a certificate authority.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	url := fmt.Sprintf("%s://%s/api/localsend/v2/register", scheme, net.JoinHostPort(ip.String(), fmt.Sprint(peer.Port)))
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		s.log.Debug("register with peer", "peer", peer.Alias, "err", err)
		return
	}
	resp.Body.Close()
}
