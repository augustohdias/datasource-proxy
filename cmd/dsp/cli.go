package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"time"
)

// The command line talks to the running proxy over its localhost API. The 2FA code goes straight from
// the user's terminal to the proxy; nothing else in between sees it.

func cliFlags(name string, args []string) (*string, []string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7878", "address of the running proxy")
	_ = fs.Parse(args)
	return addr, fs.Args()
}

func apiCall(addr, method, path string, body any, out any) error {
	var payload bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&payload).Encode(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(method, "http://"+addr+path, &payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DSP-CLI", "1")
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("the proxy is not answering on %s: %w", addr, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(res.Body).Decode(&e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return errors.New(e.Error)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

type cliSession struct {
	Environment string    `json:"environment"`
	Expires     time.Time `json:"expires"`
}

func cliUnlock(args []string) error {
	addr, rest := cliFlags("unlock", args)
	if len(rest) != 2 {
		return errors.New("usage: dsp unlock <environment> <code>")
	}
	var s cliSession
	if err := apiCall(*addr, http.MethodPost, "/api/unlock", map[string]string{"environment": rest[0], "code": rest[1]}, &s); err != nil {
		return err
	}
	fmt.Printf("escrita liberada em %s até %s\n", s.Environment, s.Expires.Local().Format("15:04:05"))
	return nil
}

func cliLock(args []string) error {
	addr, rest := cliFlags("lock", args)
	if len(rest) != 1 {
		return errors.New("usage: dsp lock <environment>")
	}
	var out map[string]string
	if err := apiCall(*addr, http.MethodPost, "/api/lock", map[string]string{"environment": rest[0]}, &out); err != nil {
		return err
	}
	fmt.Printf("escrita bloqueada em %s\n", rest[0])
	return nil
}

func cliStatus(args []string) error {
	addr, _ := cliFlags("status", args)
	var sessions []cliSession
	if err := apiCall(*addr, http.MethodGet, "/api/sessions", nil, &sessions); err != nil {
		return err
	}
	if len(sessions) == 0 {
		fmt.Println("nenhum ambiente com escrita liberada")
		return nil
	}
	for _, s := range sessions {
		fmt.Printf("%s: escrita liberada até %s\n", s.Environment, s.Expires.Local().Format("15:04:05"))
	}
	return nil
}
