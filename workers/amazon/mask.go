package amazon

import (
	"regexp"
	"strings"
)

const hidden = "‹masked›"

var (
	sensitiveKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|private[._-]?key|credential|connection[._-]?string|user[._-]?data|auth[._-]?string|api[._-]?key|authorization|access[._-]?key|passphrase|cookie|(^|[._-])pwd$)`)
	nonValue     = regexp.MustCompile(`(?i)(count|ttl|seconds|enabled|type|policy|version|expir\w*|time|duration|rotation\w*|name|id|ids|uri|url|ref|source|lifetime|arn|arns|length|units|status|mode|from)$`)
	envField     = regexp.MustCompile(`(?i)^((runtime|build)?environment(variables)?|env|envs|envvars?|\w*environmentvariables?|\w*envvariables|\w*stagevariables|stagevariableoverrides|environmentoverride|optimizationenvironment|overrideenvironment|environmentparameters)$`)
	payloadEnv   = regexp.MustCompile(`(?i)^((runtime|build)?environment(variables)?|envvars?)$`)
	envName      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	varsField    = regexp.MustCompile(`(?i)(variables|vars)$`)
	propertyName = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
	cursorKey    = regexp.MustCompile(`(?i)(nexttoken|pagetoken|paginationtoken|continuationtoken|marker|nextmarker|nextpagetoken|startingtoken|nextcontinuationtoken)$`)
)

func presigned(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "x-amz-signature=") || strings.Contains(s, "x-amz-security-token=") || strings.HasPrefix(s, "http") && strings.Contains(s, "signature=") && strings.Contains(s, "expires=")
}
func canHide(v any) bool { return v != nil && v != "" && v != hidden }
func mask(o obj, k string) int {
	if !canHide(o[k]) {
		return 0
	}
	o[k] = hidden
	return 1
}

// origin says what a walk reads.
type origin int

const (
	fromPayload  origin = iota // a Lambda payload: the function's own JSON
	fromAnswer                 // a service answer, read with its model's shapes
	fromResource               // Cloud Control properties: PascalCase names, no shapes
)

// redact masks a Lambda payload, where "environment" often holds settings: only UPPER_CASE
// text members of an environment object count as variables, and the wider names of service
// answers do not apply.
func redact(v any) int { return (&model{}).walk(shape{}, v, false, fromPayload) }

// redactResource masks Cloud Control properties. Property names are PascalCase there, so
// any other name in an environment object is a variable; an API key's own value has a
// neutral name.
func redactResource(typ string, props obj) int {
	n := (&model{}).walk(shape{}, props, false, fromResource)
	if strings.EqualFold(typ, "AWS::ApiGateway::ApiKey") {
		n += mask(props, "Value")
	}
	return n
}

// walk masks v, an instance of s.
func (m *model) walk(s shape, v any, keepCursors bool, from origin) int {
	n := 0
	for i, item := range array(v) {
		target := m.shape(s.Member.S)
		if (target.Sensitive != 0 || presigned(str(item))) && canHide(item) {
			array(v)[i] = hidden
			n++
		} else {
			n += m.walk(target, item, keepCursors, from)
		}
	}
	payload, resource := from == fromPayload, from == fromResource
	o := object(v)
	for k, val := range o {
		target := m.shape(s.M[k].S)
		if s.T == "map" {
			target = m.shape(s.Value.S)
		}
		if target.Sensitive != 0 || s.T == "map" && m.shape(s.Key.S).Sensitive != 0 || strings.EqualFold(k, "UserData") || presigned(str(val)) ||
			object(val) == nil && array(val) == nil && sensitiveKey.MatchString(k) && !nonValue.MatchString(k) && !(keepCursors && cursorKey.MatchString(k)) {
			n += mask(o, k)
			continue
		}
		env := payloadEnv.MatchString(k)
		if !payload {
			env = envField.MatchString(k) || stageVariables(s, o, k, resource)
		}
		// A map, or a Cloud Control property named for variables, holds nothing but variables.
		vars := env && (target.T == "map" || resource && varsField.MatchString(k))
		for key, x := range object(val) {
			if k == "RepositoryCredentials" || env && str(x) != "" && (vars || envName.MatchString(key) || resource && !propertyName.MatchString(key)) {
				n += mask(object(val), key)
			}
		}
		if env {
			vars := object(object(val)["Variables"])
			for name, x := range vars {
				if str(x) != "" {
					n += mask(vars, name)
				}
			}
		}
		// CodePipeline keeps a build action's variables as JSON text: [{"name":…,"value":…}].
		if text := strings.TrimSpace(str(val)); env && !payload && strings.HasPrefix(text, "[") {
			var rows []any
			if decode([]byte(text), &rows) == nil {
				if c := m.walk(shape{}, obj{"env": rows}, keepCursors, fromAnswer); c > 0 {
					o[k] = string(raw(rows))
					n += c
				}
			} else {
				// Text that cannot be read entry by entry, too large for the JSON
				// budget or not JSON at all, may still hold the values: hide all of it.
				n += mask(o, k)
			}
		}
		headers := strings.HasSuffix(k, "Headers") || !payload && strings.HasSuffix(strings.ToLower(k), "headers")
		for _, x := range array(val) {
			item := object(x)
			if env || k == "AssociationParameters" {
				for f, y := range item {
					if (strings.EqualFold(f, "value") || strings.EqualFold(f, "values")) && (str(y) != "" || array(y) != nil) {
						n += mask(item, f)
					}
				}
			}
			if headers && payload {
				n += mask(item, "HeaderValue") + mask(item, "Value")
			} else if headers {
				n += maskFold(item, "HeaderValue", "Value")
			}
			if k == "OptionSettings" && strings.HasSuffix(get(item, "Namespace"), "application:environment") {
				n += mask(item, "Value")
			}
		}
		n += m.walk(target, val, keepCursors, from)
	}
	return n
}

// stageVariables reports whether k holds API Gateway stage variables: "variables" of a stage,
// beside its name, or a Cloud Control deployment's stage description.
func stageVariables(s shape, o obj, k string, resource bool) bool {
	if strings.EqualFold(k, "StageDescription") {
		return resource
	}
	if !strings.EqualFold(k, "variables") {
		return false
	}
	for name := range s.M {
		if strings.EqualFold(name, "stageName") {
			return true
		}
	}
	return resource && hasFold(o, "stageName")
}
func hasFold(o obj, name string) bool {
	for k := range o {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}
func maskFold(o obj, names ...string) int {
	n := 0
	for k := range o {
		for _, name := range names {
			if strings.EqualFold(k, name) {
				n += mask(o, k)
				break
			}
		}
	}
	return n
}

// API Gateway returns the key itself as "value" of an API key and of a usage plan key;
// AppSync as the "id" of an API key.
func (m *model) redact(op operation, data obj) int {
	n := m.walk(m.shape(op.O), data, true, fromAnswer)
	switch m.Name + "." + op.Name {
	case "apigateway.GetApiKey", "apigateway.UpdateApiKey", "apigateway.CreateApiKey", "apigateway.GetUsagePlanKey", "apigateway.CreateUsagePlanKey":
		n += mask(data, "value")
	case "apigateway.GetApiKeys", "apigateway.GetUsagePlanKeys":
		for _, item := range array(data["items"]) {
			n += mask(object(item), "value")
		}
	case "appsync.ListApiKeys":
		for _, item := range array(data["apiKeys"]) {
			n += mask(object(item), "id")
		}
	case "appsync.UpdateApiKey", "appsync.CreateApiKey":
		n += mask(object(data["apiKey"]), "id")
	case "sqs.ReceiveMessage":
		for _, x := range array(data["Messages"]) {
			msg := object(x)
			n += mask(msg, "Body")
			for _, attr := range object(msg["MessageAttributes"]) {
				for _, key := range []string{"StringValue", "BinaryValue", "StringListValues", "BinaryListValues"} {
					n += mask(object(attr), key)
				}
			}
		}
	}
	return n
}
