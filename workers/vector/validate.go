package vector

import (
	"encoding/json"
	"errors"
	"fmt"
	checks "github.com/gaterook/grai/workers/internal/store"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	control       = regexp.MustCompile("[\\x00-\\x1f\\x7f]")
	uuid          = regexp.MustCompile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
	region        = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,63}$")
	offsetPattern = regexp.MustCompile("^[0-9]{1,9}$")
)

type refused struct{ rule, reason, hint string }

func (r refused) Error() string       { return r.reason }
func unsupported(reason string) error { return refused{"unsupported", reason, ""} }
func validText(s string, n int) bool {
	return s != "" && utf8.RuneCountInString(s) <= n && !control.MatchString(s)
}
func isChange(tool string) bool {
	return tool == create || tool == drop || tool == upsert || tool == remove || tool == metadata
}
func limit(v any, high, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	if integer(v) {
		if i, err := strconv.Atoi(fmt.Sprint(v)); err == nil && i >= 1 && i <= high {
			return i, nil
		}
	}
	return 0, fmt.Errorf("Expected a whole number from 1 to %d.", high)
}
func offset(cursor any) (int, error) {
	if cursor == nil {
		return 0, nil
	}
	if !offsetPattern.MatchString(str(cursor)) {
		return 0, errors.New("Use nextCursor of the previous page.")
	}
	return strconv.Atoi(str(cursor))
}
func (c *call) checkID(v any) error {
	if (!integer(v) && !validText(str(v), 512)) || !c.validID(v) {
		return errors.New("Invalid record id for " + c.name + ".")
	}
	return nil
}
func (c *call) parse(tool string, data json.RawMessage, maxRows int) error {
	v, err := decode(data)
	if err != nil || obj(v) == nil {
		return errors.New("Arguments must be an object.")
	}
	a := obj(v)
	c.args = a
	c.tool = tool
	if tool == list {
		if like := a["like"]; like != nil && (strings.TrimSpace(str(like)) == "" || utf8.RuneCountInString(str(like)) > 255) {
			return errors.New("like is a name with * for any characters.")
		}
		return nil
	}
	if !isChange(tool) && tool != describe && tool != query && tool != get {
		return refused{"unknown-tool", c.name + " has no such tool.", ""}
	}
	c.target = str(a["collection"])
	if strings.TrimSpace(c.target) == "" || !c.validName(c.target) {
		return refused{"bad-argument", "Invalid collection name for " + c.name + ".", "Call " + list + " to see them."}
	}
	if !c.allowed(c.target) {
		return refused{"not-listed", "This collection is not available on this connection.", "Call " + list + " to see the ones agents may use."}
	}
	if tool == describe {
		return nil
	}
	if tool != create && tool != drop && a["namespace"] != nil {
		c.ns = str(a["namespace"])
		if c.namespace == "" || !validText(c.ns, 512) {
			return errors.New("Invalid namespace for " + c.name + ".")
		}
	}
	if tool == get || tool == query || tool == remove {
		if f := a["filter"]; f != nil && (obj(f) == nil || len(obj(f)) != 0) {
			c.filter, err = checks.ParseFilter(f, c.validFilter)
			if err != nil {
				return refused{"bad-filter", err.Error(), ""}
			}
		}
	}
	if (tool == get || tool == remove) && a["ids"] != nil {
		ids := arr(a["ids"])
		cap := 100
		if tool == remove {
			cap = 1000
		}
		if len(ids) == 0 {
			return errors.New("ids is a nonempty list.")
		}
		if len(ids) > cap {
			return refused{"too-many", fmt.Sprintf("At most %d ids per call.", cap), "Split them into several calls."}
		}
		seen := map[any]bool{}
		for _, id := range ids {
			if err := c.checkID(id); err != nil {
				return err
			}
			if seen[id] {
				return errors.New("Duplicate id.")
			}
			seen[id] = true
		}
		if c.filter != nil || a["filter"] != nil && tool == remove {
			return errors.New("Give ids or a filter, not both.")
		}
		c.ids = ids
	}
	switch tool {
	case create:
		c.op = "create"
		if d := a["dimension"]; d != nil {
			if _, err := limit(d, 20000, 0); err != nil {
				return err
			}
		}
		if a["metric"] == nil {
			a["metric"] = "cosine"
		}
		if !slices.Contains([]string{"cosine", "dot", "euclidean"}, str(a["metric"])) {
			return errors.New("metric is cosine, dot or euclidean.")
		}
		if a["cloud"] != nil && !slices.Contains([]string{"aws", "gcp", "azure"}, str(a["cloud"])) {
			return errors.New("cloud is aws, gcp or azure.")
		}
		if a["region"] != nil && !region.MatchString(str(a["region"])) {
			return errors.New("Invalid cloud region.")
		}
		if c.name != "Pinecone" && (a["cloud"] != nil || a["region"] != nil) {
			return unsupported("Only Pinecone supports cloud and region.")
		}
	case drop:
		c.op = "drop"
	case get:
		if cursor := a["cursor"]; cursor != nil && (len(c.ids) != 0 || str(cursor) == "" || utf8.RuneCountInString(str(cursor)) > 2048) {
			return errors.New("cursor pages through a filter's records.")
		}
		c.limit, err = limit(a["limit"], 100, 10)
	case query:
		n := 0
		for _, key := range []string{"vector", "id", "text"} {
			if a[key] != nil {
				n++
			}
		}
		if n != 1 {
			return errors.New("Search near exactly one of vector, id or text.")
		}
		if a["vector"] != nil && !checks.ValidVector(a["vector"]) {
			return errors.New("vector is a list of 1 to 20,000 finite numbers.")
		}
		if a["id"] != nil {
			if err := c.checkID(a["id"]); err != nil {
				return err
			}
		}
		if a["text"] != nil && (strings.TrimSpace(str(a["text"])) == "" || utf8.RuneCountInString(str(a["text"])) > 4000) {
			return errors.New("text has 1 to 4,000 characters.")
		}
		if a["vectorName"] != nil && (strings.TrimSpace(str(a["vectorName"])) == "" || utf8.RuneCountInString(str(a["vectorName"])) > 255) {
			return errors.New("Invalid vectorName.")
		}
		mode := strings.ToLower(str(a["textMode"]))
		if a["textMode"] != nil && !slices.Contains([]string{"semantic", "keyword", "hybrid"}, mode) {
			return errors.New("textMode is semantic, keyword or hybrid.")
		}
		c.limit, err = limit(a["topK"], 100, 10)
	case remove:
		c.op = "delete"
		if len(c.ids) == 0 {
			if a["filter"] == nil {
				return errors.New("Name the ids or filter of records to delete.")
			}
			if c.filter == nil {
				return refused{"bad-filter", "An empty filter would match every record.", "Specify a filter."}
			}
			c.op = "deleteWhere"
		}
	case metadata:
		if !c.metadata {
			return unsupported(c.name + " has no metadata update tool.")
		}
		c.op = "metadata"
		for k := range a {
			if !slices.Contains([]string{"connection", "collection", "namespace", "id", "metadata", "note"}, k) {
				return errors.New("Only metadata can be updated.")
			}
		}
		if err := c.checkID(a["id"]); err != nil {
			return err
		}
		if len(obj(a["metadata"])) == 0 || len(raw(a["metadata"])) > 65536 {
			return errors.New("metadata is a nonempty object of at most 64 KiB.")
		}
		r := object{"id": a["id"], "metadata": a["metadata"]}
		if err := c.validateRecord(r); err != nil {
			return err
		}
		c.records = []any{r}
	case upsert:
		c.op = "upsert"
		if err := c.parseRecords(arr(a["records"])); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	c.limit = min(c.limit, maxRows)
	return c.validate(c)
}
func (c *call) parseRecords(records []any) error {
	if len(records) == 0 {
		return errors.New("records is a nonempty list.")
	}
	if len(records) > 100 {
		return refused{"too-many", "One upsert writes at most 100 records.", "Split them into several upserts."}
	}
	seen := map[any]bool{}
	for _, item := range records {
		r := obj(item)
		for k, v := range r {
			if !slices.Contains([]string{"id", "vector", "document", "metadata"}, k) {
				return errors.New("Unexpected record field.")
			}
			if v == nil {
				delete(r, k)
			}
		}
		id := r["id"]
		if err := c.checkID(id); err != nil {
			return err
		}
		if seen[id] {
			return errors.New("Duplicate record id.")
		}
		seen[id] = true
		if v := r["vector"]; v != nil && !checks.ValidVector(v) {
			if len(obj(v)) < 1 || len(obj(v)) > 16 {
				return errors.New("Invalid record vector.")
			}
			for _, vec := range obj(v) {
				if !checks.ValidVector(vec) {
					return errors.New("Invalid named vector.")
				}
			}
		}
		if r["metadata"] != nil && obj(r["metadata"]) == nil {
			return errors.New("metadata must be an object.")
		}
		if r["document"] != nil {
			if _, ok := r["document"].(string); !ok {
				return errors.New("document must be text.")
			}
		}
		if err := c.validateRecord(r); err != nil {
			return refused{"bad-record", err.Error(), ""}
		}
	}
	if len(raw(records)) > 1<<20 {
		return refused{"too-large", "One upsert is at most 1 MiB of records.", "Split them into several upserts."}
	}
	c.records = records
	return nil
}

type condition = checks.Condition

func validVector(v any) bool { return checks.ValidVector(v) }
func scalar(v any) string    { return checks.Scalar(v) }
