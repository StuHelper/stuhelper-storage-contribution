package postgres

import contribution "github.com/StuHelper/stuhelper-storage-contribution"

func (t *transaction) CurrentPolicyRevision() (contribution.PolicyRevision, error) {
	row, err := read[contribution.PolicyWrite](t, `SELECT data FROM contribution.policy_revisions ORDER BY revision DESC LIMIT 1`)
	return row.PolicyRevision, err
}

func (t *transaction) PolicyRevisionByRequest(key string) (contribution.PolicyWrite, error) {
	return read[contribution.PolicyWrite](t, `SELECT data FROM contribution.policy_revisions WHERE request_key=$1`, key)
}

func (t *transaction) AppendPolicyRevision(write contribution.PolicyWrite) error {
	return t.save(`INSERT INTO contribution.policy_revisions(revision,request_key,data) VALUES($1,$2,$3)`, write, write.Revision, write.RequestKey)
}
