package awsauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type Statement struct {
	Effect    string   `json:"Effect"`
	Actions   []string `json:"Action"`
	Resources []string `json:"Resource"`
}

func Allow(actions string, resources ...string) Statement {
	if len(resources) == 0 {
		resources = []string{"*"}
	}
	return Statement{"Allow", strings.Fields(actions), resources}
}
func Deny(actions string, resources ...string) Statement {
	s := Allow(actions, resources...)
	s.Effect = "Deny"
	return s
}
func Policy(statements ...Statement) string {
	b, _ := json.Marshal(struct {
		Version   string      `json:"Version"`
		Statement []Statement `json:"Statement"`
	}{"2012-10-17", statements})
	return string(b)
}
func Partition(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "aws-cn"
	}
	if strings.HasPrefix(region, "us-gov-") {
		return "aws-us-gov"
	}
	return "aws"
}

// Client retains credentials only for one GPP request and keeps sessions of
// different policy scopes separate, including prepare, read and write.
type Client struct {
	Spec     Spec
	Label    string
	NoPolicy bool
	keys     map[string]aws.Credentials
}

func (c *Client) Credentials(ctx context.Context, s worker.Session, policy string) (aws.Credentials, error) {
	if c.NoPolicy || c.Spec.RoleARN == "" {
		policy = ""
	}
	if keys, ok := c.keys[policy]; ok && !keys.Expired() {
		return keys, nil
	}
	keys, e := c.Spec.resolve(ctx, s, c.Label, policy, !c.NoPolicy)
	if e == nil {
		if c.keys == nil {
			c.keys = map[string]aws.Credentials{}
		}
		c.keys[policy] = keys
	}
	return keys, e
}
func (c *Client) Identity(ctx context.Context, s worker.Session, policy string) (string, string, error) {
	keys, e := c.Credentials(ctx, s, policy)
	if e != nil {
		return "", "", e
	}
	return c.Spec.CallerIdentity(ctx, s, keys)
}

type RPC struct {
	Client
	Target, Service, Endpoint, ContentType string
}

const Unknown = worker.PublicError("Outcome unknown. Check the operation in AWS before retrying.")
const InvalidResponse = worker.PublicError("AWS returned an invalid or incomplete response.")

func (c *RPC) Call(ctx context.Context, s worker.Session, op, policy string, body any, mutation bool) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	keys, e := c.Credentials(ctx, s, policy)
	if e != nil {
		return nil, e
	}
	data, e := json.Marshal(body)
	if e != nil {
		return nil, worker.PublicError("Invalid AWS API request.")
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://" + c.Spec.Endpoint(c.Service) + "/"
	}
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(data))
	if e != nil {
		return nil, worker.PublicError("Invalid AWS service endpoint.")
	}
	ct := c.ContentType
	if ct == "" {
		ct = "application/x-amz-json-1.1"
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Amz-Target", c.Target+"."+op)
	if e = c.Spec.SignWith(ctx, s, keys, req, data, c.Service); e != nil {
		return nil, e
	}
	resp, e := s.Do(req)
	uncertain := InvalidResponse
	if mutation {
		uncertain = Unknown
	}
	if e != nil {
		return nil, uncertain
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if mutation && resp.StatusCode >= 500 {
			return nil, Unknown
		}
		return nil, worker.PublicError(fmt.Sprintf("AWS %s returned HTTP %d. Check the request, account and permissions.", op, resp.StatusCode))
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 32<<20+1))
	if e != nil || len(b) > 32<<20 {
		return nil, uncertain
	}
	if len(b) == 0 {
		return map[string]any{}, nil
	}
	if e := jsonbudget.Check(b); e != nil {
		// A change may have happened even though its answer cannot be read.
		if mutation {
			return nil, Unknown
		}
		return nil, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out map[string]any
	if d.Decode(&out) != nil || out == nil || d.Decode(new(any)) != io.EOF {
		return nil, uncertain
	}
	return out, nil
}
