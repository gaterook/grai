// Package awsauth resolves only the AWS credential source chosen by the
// connection. It never uses an ambient provider chain or an endpoint from
// process environment variables or shared configuration.
package awsauth

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/gaterook/grai/internal/worker"
)

type Spec struct {
	Source, AccessKeyID, Profile, RoleARN, ExternalID string
	SessionSeconds                                    int
	region, pointer                                   string
}

var regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
var accessID = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16}$`)
var roleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
var externalID = regexp.MustCompile(`^[\w+=,.@:/-]{2,}$`)
var badSessionChar = regexp.MustCompile(`[^\w+=,.@-]`)

func Parse(data json.RawMessage, pointer, region string) (Spec, error) {
	v := Spec{Source: "accessKey", SessionSeconds: 900, region: region, pointer: pointer}
	if json.Unmarshal(data, &v) != nil || !regionName.MatchString(region) {
		return v, worker.PublicError("Choose valid AWS credentials and a signing region.")
	}
	switch v.Source {
	case "accessKey":
		if !accessID.MatchString(v.AccessKeyID) {
			return v, worker.PublicError("The AWS access key ID must contain 20 characters.")
		}
	case "profile":
		if strings.TrimSpace(v.Profile) == "" {
			return v, worker.PublicError("Select an AWS profile.")
		}
	default:
		return v, worker.PublicError("Unsupported AWS credential source.")
	}
	if v.RoleARN != "" && !roleARN.MatchString(v.RoleARN) || v.ExternalID != "" && (len(v.ExternalID) > 1224 || !externalID.MatchString(v.ExternalID)) || v.SessionSeconds < 900 || v.SessionSeconds > 3600 {
		return v, worker.PublicError("Check the role ARN, external ID and session duration (900–3600 seconds).")
	}
	return v, nil
}

func load(ctx context.Context, home, name string) (config.SharedConfig, error) {
	if !filepath.IsAbs(home) || name == "" {
		return config.SharedConfig{}, worker.PublicError("AWS profile unavailable.")
	}
	dir := filepath.Join(home, ".aws")
	v, e := config.LoadSharedConfigProfile(ctx, name, func(o *config.LoadSharedConfigOptions) {
		o.ConfigFiles = []string{filepath.Join(dir, "config")}
		o.CredentialsFiles = []string{filepath.Join(dir, "credentials")}
	})
	if e != nil {
		return config.SharedConfig{}, worker.PublicError("Check the selected profile in ~/.aws/config and ~/.aws/credentials.")
	}
	if v.CredentialSource != "" || v.SourceProfileName != "" || v.RoleARN != "" || v.WebIdentityTokenFile != "" || v.SSOSessionName != "" || v.SSOStartURL != "" || v.SSOAccountID != "" || v.SSORoleName != "" {
		return config.SharedConfig{}, worker.PublicError("Use a profile with local keys. Set the role on the connection to apply its session policy.")
	}
	return v, nil
}

// Profiles reads only the section names for local suggestions. It never
// retrieves credentials or invokes a credential process.
func Profiles(ctx context.Context, home, selected string) ([]string, string, bool) {
	if !filepath.IsAbs(home) {
		return nil, "", false
	}
	var names []string
	for _, name := range []string{"config", "credentials"} {
		f, e := os.Open(filepath.Join(home, ".aws", name))
		if e != nil {
			continue
		}
		scanner := bufio.NewScanner(io.LimitReader(f, 2<<20))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if len(line) < 3 || line[0] != '[' || !strings.HasSuffix(line, "]") {
				continue
			}
			profile := strings.TrimSpace(line[1 : len(line)-1])
			if name == "config" && profile != "default" {
				var ok bool
				profile, ok = strings.CutPrefix(profile, "profile ")
				if !ok {
					continue
				}
			}
			if len(profile) > 0 && len(profile) <= 256 && !strings.ContainsAny(profile, "\t\r\n") {
				names = append(names, profile)
			}
		}
		f.Close()
	}
	slices.Sort(names)
	p, _ := load(ctx, home, selected)
	return slices.Compact(names), p.Region, p.CredentialProcess != ""
}

func (v Spec) base(ctx context.Context, s worker.Session) (aws.Credentials, error) {
	if v.Source == "accessKey" {
		key, e := s.Secret(ctx, v.pointer+"/secretAccessKey")
		if e != nil || key == "" {
			return aws.Credentials{}, worker.PublicError("Set the AWS secret access key.")
		}
		return aws.Credentials{AccessKeyID: v.AccessKeyID, SecretAccessKey: key, Source: "connection"}, nil
	}
	profile, e := load(ctx, s.UserHome, v.Profile)
	if e != nil {
		return aws.Credentials{}, e
	}
	if profile.Credentials.HasKeys() {
		return profile.Credentials, nil
	}
	if profile.CredentialProcess == "" {
		return aws.Credentials{}, worker.PublicError("The AWS profile contains no keys.")
	}
	// The process comes exclusively from the selected local profile. Do not
	// let it consume protocol input or write credential diagnostics to logs.
	command := processcreds.DefaultNewCommandBuilder{Args: []string{profile.CredentialProcess}}
	provider := processcreds.NewProviderCommand(processcreds.NewCommandBuilderFunc(func(ctx context.Context) (*exec.Cmd, error) {
		cmd, e := command.NewCommand(ctx)
		if e == nil {
			cmd.Stdin = nil
			cmd.Stderr = io.Discard
		}
		return cmd, e
	}))
	keys, e := provider.Retrieve(ctx)
	if e != nil {
		return aws.Credentials{}, worker.PublicError("The AWS profile credential process failed.")
	}
	return keys, nil
}

type stsHTTP struct {
	host string
	do   func(*http.Request) (*http.Response, error)
}

func (c stsHTTP) Do(r *http.Request) (*http.Response, error) {
	if c.do == nil || r.Method != "POST" || r.URL.Scheme != "https" || r.URL.Host != c.host || r.URL.User != nil || r.URL.Path != "/" || r.URL.RawQuery != "" {
		return nil, worker.PublicError("Unexpected AWS STS endpoint.")
	}
	return c.do(r)
}
func remember(s worker.Session, values ...string) error {
	if s.Taint == nil {
		return worker.PublicError("AWS credential masking is unavailable.")
	}
	for _, v := range values {
		if v != "" && s.Taint(v) != nil {
			return worker.PublicError("AWS credential masking limit exceeded.")
		}
	}
	return nil
}

func (v Spec) Resolve(ctx context.Context, s worker.Session, label, policy string) (aws.Credentials, error) {
	return v.resolve(ctx, s, label, policy, true)
}
func (v Spec) resolve(ctx context.Context, s worker.Session, label, policy string, apply bool) (aws.Credentials, error) {
	keys, e := v.base(ctx, s)
	if e != nil {
		return aws.Credentials{}, e
	}
	if e := remember(s, keys.AccessKeyID, keys.SecretAccessKey, keys.SessionToken); e != nil {
		return aws.Credentials{}, e
	}
	if v.RoleARN == "" {
		return keys, nil
	}
	if apply && (policy == "" || len(policy) > 2048) {
		return aws.Credentials{}, worker.PublicError("Missing or oversized role session policy.")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	api := v.stsClient(s, keys)
	name := badSessionChar.ReplaceAllString("gaterook-"+label, "-")
	in := &sts.AssumeRoleInput{RoleArn: aws.String(v.RoleARN), RoleSessionName: aws.String(name[:min(64, len(name))]), DurationSeconds: aws.Int32(int32(v.SessionSeconds))}
	if apply {
		in.Policy = aws.String(policy)
	}
	if v.ExternalID != "" {
		in.ExternalId = aws.String(v.ExternalID)
	}
	out, e := api.AssumeRole(ctx, in)
	if e != nil || out.Credentials == nil {
		return aws.Credentials{}, worker.PublicError("AWS STS AssumeRole failed. Check the selected role, external ID and trust policy.")
	}
	c := out.Credentials
	assumed := aws.Credentials{AccessKeyID: aws.ToString(c.AccessKeyId), SecretAccessKey: aws.ToString(c.SecretAccessKey), SessionToken: aws.ToString(c.SessionToken), CanExpire: true, Expires: aws.ToTime(c.Expiration), Source: "AssumeRole"}
	if !assumed.HasKeys() || assumed.SessionToken == "" || assumed.Expired() {
		return aws.Credentials{}, worker.PublicError("AWS returned unusable role credentials.")
	}
	if e = remember(s, assumed.AccessKeyID, assumed.SecretAccessKey, assumed.SessionToken); e != nil {
		return aws.Credentials{}, e
	}
	return assumed, nil
}
func (v Spec) Sign(ctx context.Context, s worker.Session, req *http.Request, body []byte, service, label, policy string) error {
	keys, e := v.Resolve(ctx, s, label, policy)
	if e != nil {
		return e
	}
	return v.SignWith(ctx, s, keys, req, body, service)
}

// SignWith reuses credentials only within the same call and role session.
func (v Spec) SignWith(ctx context.Context, s worker.Session, keys aws.Credentials, req *http.Request, body []byte, service string) error {
	digest := sha256.Sum256(body)
	hash := hex.EncodeToString(digest[:])
	req.Header.Set("X-Amz-Content-Sha256", hash)
	// The SDK canonicalizes query parameter order for the signature. Transmit
	// the approved byte-for-byte request target, preserving repeated values.
	signed := req.Clone(ctx)
	if e := v4.NewSigner().SignHTTP(ctx, keys, signed, hash, service, v.region, time.Now().UTC(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = service == "s3" }); e != nil {
		return worker.PublicError("AWS request signing failed.")
	}
	req.Header = signed.Header
	return remember(s, req.Header.Get("Authorization"))
}

func (v Spec) Endpoint(service string) string {
	host := service + "." + v.region + ".amazonaws.com"
	if strings.HasPrefix(v.region, "cn-") {
		host += ".cn"
	}
	return host
}
func (v Spec) stsClient(s worker.Session, keys aws.Credentials) *sts.Client {
	host := v.Endpoint("sts")
	return sts.New(sts.Options{Region: v.region, Credentials: credentials.NewStaticCredentialsProvider(keys.AccessKeyID, keys.SecretAccessKey, keys.SessionToken), BaseEndpoint: aws.String("https://" + host), HTTPClient: stsHTTP{host, s.DoAWS}, RetryMaxAttempts: 1})
}
func (v Spec) CallerIdentity(ctx context.Context, s worker.Session, keys aws.Credentials) (arn, account string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, e := v.stsClient(s, keys).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if e != nil || out.Arn == nil || out.Account == nil {
		return "", "", worker.PublicError("AWS STS could not identify the caller. Check credentials and region.")
	}
	return *out.Arn, *out.Account, nil
}

// CompatibleS3 accepts a provider-specific signing region and static key ID.
// A custom S3 endpoint never receives an AWS profile or assumed role.
func CompatibleS3(data json.RawMessage, pointer, region string) (Spec, error) {
	v := Spec{Source: "accessKey", region: region, pointer: pointer}
	if json.Unmarshal(data, &v) != nil || v.Source != "accessKey" || v.RoleARN != "" || !s3Region.MatchString(region) || !s3Key.MatchString(v.AccessKeyID) {
		return v, worker.PublicError("Use a provider access key and signing region for this S3-compatible endpoint.")
	}
	return v, nil
}

var s3Region = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")
var s3Key = regexp.MustCompile("^[A-Za-z0-9._+-]{3,128}$")

// SignRegion uses a model's signing region, keeping STS and credentials bound
// to the connection region, including for global services.
func (v Spec) SignRegion(ctx context.Context, s worker.Session, keys aws.Credentials, req *http.Request, body []byte, service, region string) error {
	v.region = region
	return v.SignWith(ctx, s, keys, req, body, service)
}
