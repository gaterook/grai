package warehouses

import (
	"fmt"
	"regexp"

	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/google/uuid"
)

const rsCursor = "rs1."

var rsStatement = regexp.MustCompile("^[a-z0-9]{8}(-[a-z0-9]{4}){3}-[a-z0-9]{12}(:[0-9]{1,2})?$")
var rsRows = regexp.MustCompile("rows=([0-9]{1,19})")

func (c *redshift) prepare(r *request, v *gpp.ActionPreview) error {
	if r.sql.text == "" || get(r.args, "cursor") != "" {
		return nil
	}
	v.Fields = append(v.Fields, gpp.ActionField{Label: "Warehouse", Value: c.warehouse}, gpp.ActionField{Label: "Database", Value: c.database}, gpp.ActionField{Label: "Sign in", Value: c.signIn})
	if !c.explainable {
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Plan", Value: "No Redshift plan is available for this statement."})
		return nil
	}
	sub, e := c.batch(r, "EXPLAIN "+r.sql.text, !r.sql.write, false)
	if e != nil {
		return e
	}
	var lines []string
	req := obj{"Id": sub["Id"]}
	for page := 0; page < 5; page++ {
		data, e := c.rpc(r, "GetStatementResult", c.policy("read"), req, false)
		if e != nil {
			return e
		}
		for _, v := range array(data["Records"]) {
			cells := array(v)
			if len(cells) == 0 {
				return malformed
			}
			lines = append(lines, get(object(cells[0]), "stringValue"))
		}
		if get(data, "NextToken") == "" || len(lines) >= 30 {
			break
		}
		req["NextToken"] = data["NextToken"]
	}
	if len(lines) == 0 {
		return malformed
	}
	plan := strings.Join(lines[:min(30, len(lines))], "\n")
	if n := rsRows.FindStringSubmatch(plan); n != nil {
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Rows (estimate)", Value: n[1]})
	}
	v.Impact = append(v.Impact, gpp.ActionField{Label: "Plan", Value: clip(plan, 2000)})
	return nil
}
func (c *redshift) run(r *request) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	if r.op == "execute" {
		if r.approvalID == "" {
			return zero, denied
		}
		body := c.target()
		body["Sql"] = r.sql.text
		body["ClientToken"] = approvalToken("gaterook-redshift|", r.approvalID)
		m, e := c.submit(r, body, true, true)
		if e != nil {
			return zero, e
		}
		out := obj{"committed": true, "statement": r.sql.kind, "statementId": m["Id"]}
		if r.sql.target != "" {
			out["target"] = r.sql.target
		}
		if n := awsNumber(m["ResultRows"]); n != nil {
			out["rowsAffected"] = n
		}
		return result(out, r.sql.kind+" completed."), nil
	}
	if r.op == "describe_table" {
		return c.columns(r)
	}
	p, e := r.awsPosition(rsCursor)
	if e != nil {
		return zero, e
	}
	if r.op != "query" {
		return c.list(r, p)
	}
	facts := obj{}
	if p.ID == "" {
		sub, e := c.batch(r, r.sql.text, true, true)
		if e != nil {
			return zero, e
		}
		p.ID = get(sub, "Id")
		facts["statement"] = p.ID
		for k, key := range map[string]string{"ResultRows": "resultRows", "ResultSize": "resultBytes", "RedshiftQueryId": "redshiftQueryId"} {
			if n := awsNumber(sub[k]); n != nil {
				facts[key] = n
			}
		}
		if sub["HasResultSet"] == false {
			return result(facts, "The statement returned no rows."), nil
		}
	}
	if !rsStatement.MatchString(p.ID) {
		return zero, invalidCursor
	}
	facts["statement"] = p.ID
	return c.rows(r, p, facts)
}
func (c *redshift) batch(r *request, sql string, read, record bool) (obj, error) {
	ms := max(int64(1000), min(r.limits.StatementTimeoutMs, awsTimeLeft(r.ctx).Milliseconds()-1000))
	begin := "BEGIN"
	if read {
		begin += " READ ONLY"
	}
	body := c.target()
	body["Sqls"] = []string{fmt.Sprintf("SET statement_timeout TO %d", ms), begin, sql, "ROLLBACK"}
	body["ExecutionMode"] = "AUTO_COMMIT"
	m, e := c.submit(r, body, false, record)
	if e != nil {
		return nil, e
	}
	subs := array(m["SubStatements"])
	if len(subs) != 4 || object(subs[1])["Status"] != "FINISHED" || object(subs[2])["Status"] != "FINISHED" {
		return nil, worker.PublicError("Redshift did not confirm the transaction or its query. No result was used.")
	}
	sub := object(subs[2])
	if !rsStatement.MatchString(get(sub, "Id")) {
		return nil, malformed
	}
	return sub, nil
}
func rsWait(r *request, req obj) {
	if n := min(20, int(awsTimeLeft(r.ctx)/time.Second)-2); n > 0 {
		req["WaitTimeSeconds"] = n
	}
}
func (c *redshift) submit(r *request, body obj, write, record bool) (obj, error) {
	op, policy := "BatchExecuteStatement", c.policy("read")
	if write {
		op, policy = "ExecuteStatement", c.policy("change")
	}
	if len(c.parameters) > 0 {
		body["Parameters"] = c.parameters
	}
	name := get(body, "ClientToken")
	if name == "" {
		name = uuid.NewString()
	}
	body["StatementName"] = "gaterook " + name
	rsWait(r, body)
	m, e := c.rpc(r, op, policy, body, write)
	if e != nil {
		return nil, e
	}
	id := get(m, "Id")
	if !rsStatement.MatchString(id) {
		if write {
			return nil, awsauth.Unknown
		}
		return nil, malformed
	}
	if record {
		r.submitted(id)
	}
	long := true
	for tries := 0; tries < 200 && awsTimeLeft(r.ctx) > 1500*time.Millisecond && r.ctx.Err() == nil; tries++ {
		req := obj{"Id": id}
		if long {
			rsWait(r, req)
		}
		data, e := c.rpc(r, "DescribeStatement", policy, req, false)
		if e != nil {
			if long && req["WaitTimeSeconds"] != nil {
				long = false
				continue
			}
			if write {
				return nil, awsauth.Unknown
			}
			return nil, e
		}
		if data["Id"] != id {
			if write {
				return nil, awsauth.Unknown
			}
			return nil, malformed
		}
		state := rsState(data)
		if record {
			r.observeAWS(id, state)
		}
		switch state["state"] {
		case "SUCCEEDED":
			return data, nil
		case "FAILED", "CANCELLED":
			return nil, worker.PublicError("Redshift failed or cancelled this statement. Check the job before retrying.")
		}
		if pause(r.ctx, 200*time.Millisecond) != nil {
			break
		}
	}
	if !write {
		r.cancelAWS(c.cancel, id)
	}
	return nil, awsWaitError(write)
}
func rsState(m obj) obj {
	state := map[string]string{"SUBMITTED": "QUEUED", "PICKED": "QUEUED", "STARTED": "RUNNING", "FINISHED": "SUCCEEDED", "ABORTED": "CANCELLED", "FAILED": "FAILED"}[get(m, "Status")]
	if state == "" {
		state = "UNKNOWN"
	}
	return obj{"state": state}
}
func (c *redshift) status(r *request, id string) (obj, error) {
	m, e := c.rpc(r, "DescribeStatement", c.policy("DescribeStatement"), obj{"Id": id}, false)
	if e != nil {
		return nil, e
	}
	if m["Id"] != id || m["Database"] != c.database || c.cluster != "" && m["ClusterIdentifier"] != c.cluster || c.group != "" && m["WorkgroupName"] != c.group {
		return nil, denied
	}
	return rsState(m), nil
}
func (c *redshift) cancel(r *request, id string) error {
	m, e := c.rpc(r, "CancelStatement", c.policy("CancelStatement"), obj{"Id": id}, true)
	if e != nil {
		return e
	}
	if m["Status"] != true {
		return worker.PublicError("Redshift did not confirm the cancellation. Check job status.")
	}
	return nil
}
