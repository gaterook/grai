package amazon

import (
	"regexp"
	"strings"
)

const hidden = "‹masked›"

var (
	sensitiveKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|private_?key|credential|connection_?string|user_?data|auth_?string|api[_-]?key|authorization|access[_-]?key|passphrase|cookie|(^|_)pwd$)`)
	nonValue     = regexp.MustCompile(`(?i)(count|ttl|seconds|enabled|type|policy|version|expir\w*|time|duration|rotation\w*|name|id|ids|uri|url|ref|source|lifetime|arn|arns|length|units|status|mode|from)$`)
	envField     = regexp.MustCompile(`(?i)^((runtime|build)?environment(variables)?|envvars?)$`)
	envName      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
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
func redact(v any) int { return (&model{}).walk(shape{}, v, false) }
func (m *model) walk(s shape, v any, keepCursors bool) int {
	n := 0
	for i, item := range array(v) {
		target := m.shape(s.Member.S)
		if (target.Sensitive != 0 || presigned(str(item))) && canHide(item) {
			array(v)[i] = hidden
			n++
		} else {
			n += m.walk(target, item, keepCursors)
		}
	}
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
		env := envField.MatchString(k)
		for key := range object(val) {
			if env && envName.MatchString(key) || k == "RepositoryCredentials" {
				n += mask(object(val), key)
			}
		}
		if env {
			vars := object(object(val)["Variables"])
			for name := range vars {
				n += mask(vars, name)
			}
		}
		for _, x := range array(val) {
			item := object(x)
			if env || k == "AssociationParameters" {
				for f := range item {
					if strings.EqualFold(f, "value") || strings.EqualFold(f, "values") {
						n += mask(item, f)
					}
				}
			}
			if strings.HasSuffix(k, "Headers") {
				n += mask(item, "HeaderValue") + mask(item, "Value")
			}
			if k == "OptionSettings" && strings.HasSuffix(get(item, "Namespace"), "application:environment") {
				n += mask(item, "Value")
			}
		}
		n += m.walk(target, val, keepCursors)
	}
	return n
}
func (m *model) redact(op operation, data obj) int {
	n := m.walk(m.shape(op.O), data, true)
	switch m.Name + "." + op.Name {
	case "apigateway.GetApiKey", "apigateway.UpdateApiKey":
		n += mask(data, "value")
	case "apigateway.GetApiKeys":
		for _, item := range array(data["items"]) {
			n += mask(object(item), "value")
		}
	case "appsync.ListApiKeys":
		for _, item := range array(data["apiKeys"]) {
			n += mask(object(item), "id")
		}
	case "appsync.UpdateApiKey":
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
