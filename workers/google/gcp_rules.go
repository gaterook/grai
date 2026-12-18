package google

// Keep the data-plane and secret-producing method exclusions separate from
// environment service permissions. Both checks apply to every call.
var cloudDeniedAPIs = []string{
	"iamcredentials",
	"sts",
	"oauth2",
	"cloudasset",
	"logging",
}
var cloudSecretMethods = []string{
	"access",
	"getAuthString",
	"getSerialPortOutput",
	"getScreenshot",
	"getGuestAttributes",
	"generateDownloadUrl",
	"generateUploadUrl",
	"generateAccessToken",
	"generateIdToken",
	"signBlob",
	"signJwt",
	"getKeyString",
	"fetchReadToken",
	"fetchReadWriteToken",
	"generateEphemeralCert",
	"createEphemeral",
	"decrypt",
	"asymmetricDecrypt",
	"asymmetricSign",
	"macSign",
	"rawDecrypt",
	"rawEncrypt",
	"exportKey",
}
var cloudDeniedMethods = []string{
	"iam.projects.serviceAccounts.keys.create",
	"storage.projects.hmacKeys.create",
	"apikeys.projects.locations.keys.create",
}
var cloudDedicated = []string{
	"bigquery.jobs.list",
	"bigquery.jobs.get",
	"bigquery.jobs.cancel",
	"bigquery.jobs.delete",
	"cloudfunctions.projects.locations.functions.call",
	"firestore.projects.databases.collectionGroups.indexes.create",
	"firestore.projects.databases.collectionGroups.indexes.delete",
	"firebaserules.projects.test",
	"bigquery.jobs.query",
	"bigquery.jobs.insert",
	"bigquery.jobs.getQueryResults",
	"bigquery.tabledata.",
	"firestore.projects.databases.documents.",
	"spanner.projects.instances.databases.sessions.",
	"datastore.projects.runQuery",
	"datastore.projects.runAggregationQuery",
	"datastore.projects.lookup",
	"datastore.projects.commit",
	"monitoring.projects.timeSeries.list",
	"monitoring.projects.timeSeries.query",
}
var cloudReadPosts = []string{
	"testIamPermissions",
	"getIamPolicy",
	"getAncestry",
	"getEffectiveOrgPolicy",
	"getOrgPolicy",
	"listOrgPolicies",
	"listAvailableOrgPolicyConstraints",
}
var cloudForbidden = []string{
	"key",
	"access_token",
	"oauth_token",
	"callback",
	"alt",
	"uploadType",
	"upload_protocol",
	"$.xgafv",
	"quotaUser",
	"userIp",
}
