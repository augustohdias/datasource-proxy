package store

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParseMongoURI fills the connection fields from a mongodb:// or mongodb+srv:// connection string,
// the one Compass and Atlas show. The password comes back apart, so it goes to the vault and never
// into a stored string; nil means the string had none.
func ParseMongoURI(c Connection, uri string) (Connection, *string, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(uri), "://")
	if !ok || (scheme != "mongodb" && scheme != "mongodb+srv") {
		return c, nil, errors.New("the connection string must start with mongodb:// or mongodb+srv://")
	}
	rest, query, _ := strings.Cut(rest, "?")
	authority, path, _ := strings.Cut(rest, "/")

	var password *string
	c.Username = ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		user, pw, hasPW := strings.Cut(authority[:at], ":")
		authority = authority[at+1:]
		var err error
		if c.Username, err = url.PathUnescape(user); err != nil {
			return c, nil, fmt.Errorf("the user in the connection string is badly encoded: %w", err)
		}
		if hasPW {
			p, err := url.PathUnescape(pw)
			if err != nil {
				return c, nil, errors.New("the password in the connection string is badly encoded")
			}
			password = &p
		}
	}

	if err := mongoHosts(&c, scheme, authority); err != nil {
		return c, nil, err
	}
	db, err := url.PathUnescape(path)
	if err != nil || db == "" || strings.Contains(db, "/") {
		return c, nil, errors.New("the connection string needs the database after the host, as in mongodb+srv://user@cluster.example.net/social")
	}
	c.Database = db

	q, err := url.ParseQuery(query)
	if err != nil {
		return c, nil, fmt.Errorf("the connection string options are malformed: %w", err)
	}
	q = canonicalOptions(q)
	tls := scheme == "mongodb+srv"
	for _, key := range []string{"tls", "ssl"} {
		if v := q.Get(key); v != "" {
			if tls, err = strconv.ParseBool(v); err != nil {
				return c, nil, fmt.Errorf("option %s must be true or false", key)
			}
		}
		q.Del(key)
	}
	insecure := false
	for _, key := range []string{"tlsInsecure", "tlsAllowInvalidCertificates"} {
		insecure = insecure || q.Get(key) == "true"
		q.Del(key)
	}
	switch {
	case !tls:
		c.TLS = TLSOff
	case insecure:
		c.TLS = TLSSkipVerify
	default:
		c.TLS = TLSVerify
	}
	c.Options = q.Encode()
	return c, password, nil
}

// mongoHosts sets Host and Port. Port 0 means mongodb+srv; a seed list of several hosts is kept in
// Host as "a:27017,b:27017", with the first port in Port.
func mongoHosts(c *Connection, scheme, authority string) error {
	if authority == "" {
		return errors.New("the connection string has no host")
	}
	if scheme == "mongodb+srv" {
		if strings.ContainsAny(authority, ",:") {
			return errors.New("mongodb+srv takes a single host, without a port")
		}
		c.Host, c.Port = authority, 0
		return nil
	}
	var seeds []string
	for _, hp := range strings.Split(authority, ",") {
		host, port := hp, 27017
		if h, p, err := net.SplitHostPort(hp); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("invalid port in host %q", hp)
			}
			host, port = h, n
		}
		host = strings.Trim(host, "[]")
		if host == "" {
			return fmt.Errorf("invalid host %q", hp)
		}
		if len(seeds) == 0 {
			c.Host, c.Port = host, port
		}
		seeds = append(seeds, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	if len(seeds) > 1 {
		c.Host = strings.Join(seeds, ",")
	}
	return nil
}

// canonicalOptions spells the option keys as the allowlist does: MongoDB reads them case-insensitively.
func canonicalOptions(q url.Values) url.Values {
	known := map[string]string{}
	for key := range mongoOptions {
		known[strings.ToLower(key)] = key
	}
	for _, key := range []string{"tls", "ssl", "tlsInsecure", "tlsAllowInvalidCertificates"} {
		known[strings.ToLower(key)] = key
	}
	out := url.Values{}
	for key, values := range q {
		if k, ok := known[strings.ToLower(key)]; ok {
			key = k
		}
		out[key] = append(out[key], values...)
	}
	return out
}

// MongoURI writes a MongoDB connection back as a connection string, without the password.
func MongoURI(c Connection) string {
	if c.Host == "" {
		return ""
	}
	q, _ := url.ParseQuery(c.Options)
	scheme, host := "mongodb", c.Host
	if c.Port == 0 {
		scheme = "mongodb+srv"
		if c.TLS == TLSOff {
			q.Set("tls", "false")
		}
	} else {
		if !strings.Contains(c.Host, ",") {
			host = net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
		}
		if c.TLS != TLSOff {
			q.Set("tls", "true")
		}
	}
	if c.TLS == TLSSkipVerify {
		q.Set("tlsInsecure", "true")
	}
	user := ""
	if c.Username != "" {
		user = strings.ReplaceAll(url.QueryEscape(c.Username), "+", "%20") + "@"
	}
	out := scheme + "://" + user + host + "/" + url.PathEscape(c.Database)
	if len(q) > 0 {
		out += "?" + q.Encode()
	}
	return out
}
