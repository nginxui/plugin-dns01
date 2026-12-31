package catalog

import (
	"regexp"
	"slices"
	"testing"
)

// reCredentialName matches the names and descriptions of values that can be a
// credential. It is broader than isSecret on purpose.
var (
	reCredentialKey  = regexp.MustCompile(`KEY|TOKEN|SECRET|PASS|CREDENTIAL|SIGNATURE|CERT|AUTH|OTP|_CODE`)
	reCredentialText = regexp.MustCompile(`(?i)\b(keys?|tokens?|pass\w*|secrets?|credentials?|signature|certificate|totp|otp|pin)\b`)
)

// notSecret explains every field that reads like a credential and is none.
var notSecret = map[string]string{
	"AKAMAI_ACCOUNT_SWITCH_KEY":        "names the target account",
	"AKAMAI_EDGERC":                    "path of a file",
	"AKAMAI_EDGERC_SECTION":            "section of a file",
	"ALICLOUD_ACCESS_KEY":              "ID of a key pair",
	"ALIESA_ACCESS_KEY":                "ID of a key pair",
	"AURORA_API_KEY":                   "public half of a key pair, or the username; AURORA_SECRET signs the requests",
	"AWS_ACCESS_KEY_ID":                "ID of a key pair",
	"AWS_SHARED_CREDENTIALS_FILE":      "path of a file",
	"AZURE_AUTH_MSI_TIMEOUT":           "duration",
	"AZURE_CLIENT_CERTIFICATE_PATH":    "path of a file",
	"BAIDUCLOUD_ACCESS_KEY_ID":         "ID of a key pair",
	"CLOUDNS_AUTH_ID":                  "user ID",
	"CLOUDNS_SUB_AUTH_ID":              "user ID",
	"CLOUDRU_KEY_ID":                   "ID of a key pair",
	"DNSUPDATE_TSIG_FILE":              "path of a file",
	"DNSUPDATE_TSIG_GSS_KEYTAB_FILE":   "path of a file",
	"DNSUPDATE_TSIG_KEY":               "name of the key; DNSUPDATE_TSIG_SECRET is the key",
	"EDGEONE_SECRET_ID":                "ID of a key pair",
	"EFFICIENTIP_INSECURE_SKIP_VERIFY": "switch",
	"GCE_SERVICE_ACCOUNT_FILE":         "path of a file",
	"GEHIRN_TOKEN_ID":                  "ID of a key pair",
	"HUAWEICLOUD_ACCESS_KEY_ID":        "ID of a key pair",
	"HYPERONE_API_URL":                 "address",
	"HYPERONE_PASSPORT_LOCATION":       "path of a file",
	"IIJ_DPF_DPM_SERVICE_CODE":         "ID of the contract",
	"INFOBLOX_CA_CERTIFICATE":          "path of a file",
	"INFOBLOX_SSL_VERIFY":              "switch",
	"ISPCONFIG_INSECURE_SKIP_VERIFY":   "switch",
	"JDCLOUD_ACCESS_KEY_ID":            "ID of a key pair",
	"KEYHELP_BASE_URL":                 "address",
	"KEYHELP_HTTP_TIMEOUT":             "duration",
	"KEYHELP_POLLING_INTERVAL":         "duration",
	"KEYHELP_PROPAGATION_TIMEOUT":      "duration",
	"KEYHELP_TTL":                      "duration",
	"MYTHICBEASTS_AUTH_API_ENDPOINT":   "address",
	"NAMESURFER_API_KEY":               "name of the key; NAMESURFER_API_SECRET is the key",
	"NAMESURFER_INSECURE_SKIP_VERIFY":  "switch",
	"NIFCLOUD_ACCESS_KEY_ID":           "ID of a key pair",
	"OCI_FINGERPRINT":                  "fingerprint of the public key",
	"OCI_PRIVATE_KEY_PATH":             "path of a file",
	"OS_APPLICATION_CREDENTIAL_ID":     "ID",
	"OS_APPLICATION_CREDENTIAL_NAME":   "name",
	"OS_AUTH_URL":                      "address",
	"OTC_IDENTITY_ENDPOINT":            "address",
	"REGRU_TLS_CERT":                   "public certificate; REGRU_TLS_KEY is its key",
	"SCW_ACCESS_KEY":                   "ID of a key pair",
	"SELECTELV2_AUTH_REGION":           "region",
	"SELECTELV2_AUTH_URL":              "address",
	"TENCENTCLOUD_SECRET_ID":           "ID of a key pair",
	"TODAYNIC_AUTH_USER_ID":            "user ID",
	"TRANSIP_PRIVATE_KEY_PATH":         "path of a file",
	"UCLOUD_PUBLIC_KEY":                "public half of a key pair",
	"VOLC_ACCESSKEY":                   "ID of a key pair",
}

// withoutSecret explains every provider that has no secret field at all.
var withoutSecret = map[string]string{
	"acmedns":  "the account data is in a file or on a server",
	"bindman":  "the server asks for no credential",
	"exec":     "runs a program",
	"hyperone": "the credential is in the passport file",
	"manual":   "nothing to sign in to",
	"transip":  "the private key is in a file",
}

// TestCredentialsAreSecretFields goes over every offered provider. A field that
// reads like a credential must be secret or explained in notSecret, and a
// provider without a secret field must be explained in withoutSecret.
func TestCredentialsAreSecretFields(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	used := make(map[string]bool)
	for _, c := range list {
		hasSecret := false
		if form := c.Form(); form != nil {
			for _, f := range form.Fields {
				if f.Secret {
					hasSecret = true
					if _, listed := notSecret[f.Key]; listed {
						t.Errorf("%s: %s is secret and explained as not secret", c.Code, f.Key)
					}
					continue
				}
				description := c.Configuration.Credentials[f.Key] + " " + c.Configuration.Additional[f.Key]
				if !reCredentialKey.MatchString(f.Key) && !reCredentialText.MatchString(f.Label+" "+description) {
					continue
				}
				used[f.Key] = true
				if notSecret[f.Key] == "" {
					t.Errorf("%s: %s (%s) reads like a credential; make it secret in overrides.json or explain it in notSecret", c.Code, f.Key, f.Label)
				}
			}
		}
		if !hasSecret {
			used[c.Code] = true
			if withoutSecret[c.Code] == "" {
				t.Errorf("%s has no secret field; correct it in overrides.json or explain it in withoutSecret", c.Code)
			}
		}
	}
	for key := range notSecret {
		if !used[key] {
			t.Errorf("notSecret explains %s, which no provider offers", key)
		}
	}
	for code := range withoutSecret {
		if !used[code] {
			t.Errorf("withoutSecret explains %s, which has a secret field or is not offered", code)
		}
	}
}

func TestSecretFieldLabels(t *testing.T) {
	for _, tt := range []struct{ code, key, label string }{
		{"namesilo", "NAMESILO_API_KEY", "API key"},
		{"zilore", "ZILORE_ACCESS_KEY", "Access key"},
	} {
		f, ok := fieldByKey(mustGet(t, tt.code).Form(), tt.key)
		if !ok || !f.Secret || f.Label != tt.label {
			t.Errorf("%s = %+v, want a secret field labelled %q", tt.key, f, tt.label)
		}
	}
	// The key is what the provider reads and what a saved configuration holds.
	if keys := mustGet(t, "namesilo").Keys(); !slices.Contains(keys, "NAMESILO_API_KEY") {
		t.Errorf("namesilo keys = %v", keys)
	}
}
