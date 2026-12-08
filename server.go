package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

type server struct {
	listener       net.Listener
	powershellPath string
	pipeName       string
}

func newServer(socketPath string, powershellPath string, pipeName string) *server {
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("start listening on %s", socketPath)

	return &server{listener, powershellPath, pipeName}
}

type request struct {
	data          []byte
	resultChannel chan response
}
type response []byte

func (s *server) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)

	go func() {
		<-ctx.Done()
		log.Println("shutdown")
		s.listener.Close()
	}()

	// invoke gorountine for ssh-agent.exe
	done := make(chan struct{}, 1)
	requestQueue := make(chan request)
	go func() {
		s.server(ctx, requestQueue, done)
	}()

	wg := &sync.WaitGroup{}
	for {
		// wait for connection
		sshClient, err := s.listener.Accept()
		if err != nil {
			log.Printf("failed to accept: %s", err)
			cancel()
			break
		}

		// invoke goroutine for ssh client
		log.Printf("ssh: connected")
		wg.Add(1)
		go s.client(wg, ctx, sshClient, requestQueue)
	}

	// wait for all ssh clients to disconnect
	wg.Wait()

	// wait for ssh-agent.exe to exit
	close(requestQueue)
	<-done
}

func (s *server) server(ctx context.Context, requestQueue chan request, done chan struct{}) {
	defer close(done)

	// invoke PowerShell.exe up front so that the first request is answered quickly;
	// if this fails, it is retried when a request arrives
	rep, err := newRepeater(ctx, s.powershellPath, s.pipeName)
	if err != nil {
		log.Printf("%s", err)
	}
	defer func() {
		if rep != nil {
			rep.terminate()
		}
	}()

	// process requests sequentially; a failed request is reported to its
	// ssh client only, and the server keeps serving the following requests
	for req := range requestQueue {
		rep = s.process(ctx, rep, req)
	}
}

var maxAttempts = 3

// process forwards req to ssh-agent.exe via rep, (re)invoking PowerShell.exe
// as needed, and returns the PowerShell.exe to use for the next request (nil
// if none is running). On failure, req.resultChannel is closed.
func (s *server) process(ctx context.Context, rep *repeater, req request) *repeater {
	for attempt := 1; ctx.Err() == nil; attempt++ {
		if rep == nil {
			var err error
			rep, err = newRepeater(ctx, s.powershellPath, s.pipeName)
			if err != nil {
				log.Printf("%s; give up the request", err)
				break
			}
		}

		err := handleRequest(ctx, rep, &req)
		if err == nil {
			return rep
		}

		// this PowerShell.exe is dead or still blocked on the request; stop it
		rep.terminate()
		rep = nil

		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// the agent may still be waiting for the user (e.g., a PIN prompt);
			// resending the request would only show the prompt again
			log.Printf("[W] does not respond in %v; give up the request", readTimeLimit)
			break
		}
		if attempt == maxAttempts {
			log.Printf("failed to process the request %d times; give up the request", maxAttempts)
			break
		}
		log.Printf("[W] terminated; retry (%d/%d)", attempt+1, maxAttempts)
	}

	close(req.resultChannel)
	return rep
}

type deadliner interface {
	SetReadDeadline(time.Time) error
}

// how long to wait for a response of ssh-agent.exe; it may be waiting for
// the user to enter a PIN or to confirm the use of a key
var readTimeLimit = 5 * time.Minute

func handleRequest(ctx context.Context, rep *repeater, req *request) error {
	_, err := rep.in.Write(req.data)
	if err != nil {
		log.Printf("failed to write to [W]: %s", err)
		return err
	}
	log.Printf("[L] -> [W] (%d B)", len(req.data))

	if out, ok := rep.out.(deadliner); ok {
		err = out.SetReadDeadline(time.Now().Add(readTimeLimit))
		if err != nil {
			log.Printf("failed to set timeout: %s", err)
		}

		// stop waiting on shutdown
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			select {
			case <-ctx.Done():
				out.SetReadDeadline(time.Now()) //nolint:errcheck
			case <-stop:
			}
		}()
	}

	resp, err := readMessage(rep.out)
	if err != nil {
		log.Printf("failed to read from [W]: %s", err)
		return err
	}
	log.Printf("[L] <- [W] (%d B)", len(resp))

	if out, ok := rep.out.(deadliner); ok {
		err = out.SetReadDeadline(time.Time{})
		if err != nil {
			log.Printf("failed to set timeout: %s", err)
		}
	}

	req.resultChannel <- resp

	return nil
}

func (s *server) client(wg *sync.WaitGroup, ctx context.Context, sshClient net.Conn, requestQueue chan request) {
	defer wg.Done()
	defer sshClient.Close()

	resChan := make(chan response)

	for {
		req, err := readMessage(sshClient)
		if err != nil {
			break
		}
		log.Printf("ssh -> [L] (%d B)", len(req))

		requestQueue <- request{data: req, resultChannel: resChan}
		resp, ok := <-resChan
		if !ok {
			log.Printf("failed to get result")
			break
		}
		_, err = sshClient.Write(resp)
		if err != nil {
			log.Printf("failed to write to ssh: %s", err)
			break
		}
		log.Printf("ssh <- [L] (%d B)", len(resp))
	}
	log.Printf("ssh: closed")
}

func readMessage(from io.Reader) ([]byte, error) {
	// In ssh-agent protocol, any message consists of:
	//
	//    uint32                   message length (network order)
	//    byte                     message type
	//    byte[message length - 1] message contents
	//
	// ref: https://tools.ietf.org/html/draft-miller-ssh-agent-04

	header := make([]byte, 4)
	_, err := io.ReadFull(from, header)
	if err != nil {
		return nil, err
	}

	var n uint32
	err = binary.Read(bytes.NewReader(header), binary.BigEndian, &n)
	if err != nil {
		log.Fatal("unreachable")
	}

	body := make([]byte, n)
	_, err = io.ReadFull(from, body)
	if err != nil {
		return nil, err
	}

	return append(header, body...), nil
}
