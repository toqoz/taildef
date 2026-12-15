// Package tailnet defines the tailnet-wide objects taildef manages. It does
// not depend on any API client.
package tailnet

import (
	"encoding/json"
	"errors"
	"fmt"
)

// CheckName reports whether name can identify a tailnet in a request. The
// name becomes a URL path segment, so anything that could address another
// path is refused, as is "-", which means "whichever tailnet the credentials
// belong to".
func CheckName(name string) error {
	if name == "" || name == "-" || name == "." || name == ".." {
		return errors.New("must name the tailnet explicitly")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '@':
		default:
			return fmt.Errorf("must not contain %q", r)
		}
	}
	return nil
}

// ErrPolicyConflict reports that the policy file changed on the server after
// it was read.
var ErrPolicyConflict = errors.New("policy file was modified concurrently")

// Settings holds tailnet settings. A nil field is unmanaged in a
// configuration, unchanged in an update request, and absent from the
// response when read from the API. The JSON form is the API's own.
type Settings struct {
	ACLsExternallyManagedOn                *bool   `yaml:"aclsExternallyManagedOn,omitempty" json:"aclsExternallyManagedOn,omitempty"`
	ACLsExternalLink                       *string `yaml:"aclsExternalLink,omitempty" json:"aclsExternalLink,omitempty"`
	DevicesApprovalOn                      *bool   `yaml:"devicesApprovalOn,omitempty" json:"devicesApprovalOn,omitempty"`
	DevicesAutoUpdatesOn                   *bool   `yaml:"devicesAutoUpdatesOn,omitempty" json:"devicesAutoUpdatesOn,omitempty"`
	DevicesKeyDurationDays                 *int    `yaml:"devicesKeyDurationDays,omitempty" json:"devicesKeyDurationDays,omitempty"`
	UsersApprovalOn                        *bool   `yaml:"usersApprovalOn,omitempty" json:"usersApprovalOn,omitempty"`
	UsersRoleAllowedToJoinExternalTailnets *string `yaml:"usersRoleAllowedToJoinExternalTailnets,omitempty" json:"usersRoleAllowedToJoinExternalTailnets,omitempty"`
	NetworkFlowLoggingOn                   *bool   `yaml:"networkFlowLoggingOn,omitempty" json:"networkFlowLoggingOn,omitempty"`
	PostureIdentityCollectionOn            *bool   `yaml:"postureIdentityCollectionOn,omitempty" json:"postureIdentityCollectionOn,omitempty"`
	HTTPSEnabled                           *bool   `yaml:"httpsEnabled,omitempty" json:"httpsEnabled,omitempty"`
	RouteSelection                         *string `yaml:"routeSelection,omitempty" json:"routeSelection,omitempty"`
	AdminConsoleSessionTimeoutMinutes      *int    `yaml:"adminConsoleSessionTimeoutMinutes,omitempty" json:"adminConsoleSessionTimeoutMinutes,omitempty"`
}

// DNS holds tailnet DNS configuration. A nil field is unmanaged. A non-nil
// list is managed as a whole. Split DNS domains missing from a non-nil map
// are removed only when the configuration prunes them.
type DNS struct {
	MagicDNS    *bool                `yaml:"magicDNS,omitempty"`
	Nameservers *[]string            `yaml:"nameservers,omitempty"`
	SearchPaths *[]string            `yaml:"searchPaths,omitempty"`
	SplitDNS    *map[string][]string `yaml:"splitDNS,omitempty"`
}

// Contacts holds the tailnet contact email addresses. A nil field is
// unmanaged in a configuration, and not set when read from the API.
type Contacts struct {
	Account  *string `yaml:"account,omitempty"`
	Support  *string `yaml:"support,omitempty"`
	Security *string `yaml:"security,omitempty"`
}

// ServiceSpec is the declared part of a Tailscale Service. A nil field is
// unmanaged.
type ServiceSpec struct {
	Ports   *[]string `yaml:"ports,omitempty"`
	Tags    *[]string `yaml:"tags,omitempty"`
	Comment *string   `yaml:"comment,omitempty"`
}

// Service is a Tailscale Service as stored by the API.
type Service struct {
	Name    string
	Comment string
	Ports   []string
	Tags    []string
	// Other holds every field of the stored service that is not listed
	// above, including ones this version of taildef does not know. The
	// values are the API's JSON in a canonical form, so that equal values
	// are equal bytes. An update sends these fields back.
	Other map[string]json.RawMessage
}

// Policy is the policy file exactly as stored, with the ETag of that version.
type Policy struct {
	HuJSON string
	ETag   string
}
