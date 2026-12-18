package amazon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAllServiceModels(t *testing.T) {
	idx, e := index()
	if e != nil {
		t.Fatal(e)
	}
	supported, ops := 0, 0
	for name, entry := range idx.Services {
		if entry.Unsupported != "" {
			continue
		}
		m, e := service(name)
		if e != nil {
			t.Error(name, e)
			continue
		}
		if len(m.Operations) != entry.Operations || m.Protocol != entry.Protocol || m.IAM != entry.IAM || m.SDKID != entry.SDKID || m.SigningName == "" || len(m.Endpoints) == 0 {
			t.Error(name, len(m.Operations), entry.Operations, m.SigningName)
		}
		supported++
		ops += len(m.Operations)
		for key, op := range m.Operations {
			if op.Name != key || op.I != "" && m.shape(op.I).T == "" || op.O != "" && m.shape(op.O).T == "" {
				t.Error(name, key, "missing shapes")
			}
		}
	}
	if supported < 400 || ops < 10000 {
		t.Fatal("incomplete AWS catalog", supported, ops)
	}
	t.Log("supported services", supported, "operations", ops)
}
func TestProtocolModels(t *testing.T) {
	for _, f := range []struct {
		svc, op, protocol string
		input             obj
		body, want        string
	}{
		{"ec2", "DescribeInstances", "ec2Query", obj{"InstanceIds": []any{"i-1"}}, "InstanceId.1=i-1", ""},
		{"iam", "ListAccountAliases", "awsQuery", obj{}, "Action=ListAccountAliases", ""},
		{"ecs", "DescribeServices", "awsJson1_1", obj{"cluster": "demo", "services": []any{"one"}}, `"services":["one"]`, ""},
		{"cloudcontrol", "GetResource", "awsJson1_0", obj{"TypeName": "AWS::EC2::Instance", "Identifier": "i-1"}, `"Identifier":"i-1"`, ""},
		{"lambda", "Invoke", "restJson1", obj{"FunctionName": "do", "Qualifier": "7", "Payload": "e30="}, "{}", "/2015-03-31/functions/do/invocations?Qualifier=7"},
		{"route53", "CreateHostedZone", "restXml", obj{"Name": "a&b", "CallerReference": "1"}, "<Name>a&amp;b</Name>", "/2013-04-01/hostedzone"},
	} {
		t.Run(f.svc, func(t *testing.T) {
			m, e := service(f.svc)
			if e != nil {
				t.Fatal(e)
			}
			if m.Protocol != f.protocol {
				t.Fatal(m.Protocol)
			}
			w, e := m.wire(m.Operations[f.op], f.input, "eu-west-1")
			if e != nil || !strings.HasSuffix(w.url, f.want) || !strings.Contains(string(w.body), f.body) {
				t.Fatal(e, w.url, string(w.body))
			}
			if _, e = url.Parse(w.url); e != nil {
				t.Fatal(e)
			}
		})
	}
	for _, f := range []struct{ svc, op, xml, want string }{
		{"ec2", "DescribeInstances", `<DescribeInstancesResponse><requestId>123</requestId><reservationSet><item><reservationId>r-01</reservationId></item></reservationSet></DescribeInstancesResponse>`, `"Reservations":[{"ReservationId":"r-01"}]`},
		{"iam", "ListAccountAliases", `<ListAccountAliasesResponse><ListAccountAliasesResult><AccountAliases><member>fixture</member></AccountAliases></ListAccountAliasesResult><ResponseMetadata><RequestId>123</RequestId></ResponseMetadata></ListAccountAliasesResponse>`, `"AccountAliases":["fixture"]`},
		{"route53", "ListHostedZones", `<ListHostedZonesResponse><HostedZones><HostedZone><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesResponse>`, `"HostedZones":[{"Name":"example.com."}]`},
	} {
		m, e := service(f.svc)
		if e != nil {
			t.Fatal(e)
		}
		a := &answer{data: []byte(f.xml), headers: http.Header{}}
		out, e := m.response(m.Operations[f.op], a)
		if e != nil || !strings.Contains(string(raw(out)), f.want) || f.svc != "route53" && a.id != "123" {
			t.Error(f.svc, out, a.id, e)
		}
	}
	if _, e := xmlTree([]byte(`<!DOCTYPE s><s/>`)); e == nil {
		t.Fatal("directive accepted")
	}
}
