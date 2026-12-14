// Package tailnet defines the tailnet-wide objects taildef manages and the
// API surface it needs. It does not depend on any API client.
package tailnet

import (
	"context"
	"errors"
	"fmt"
)

// ManagedAnnotation marks a service that taildef has written. Only marked
// services are deleted when they disappear from the configuration.
const (
	ManagedAnnotation      = "taildef/managed"
	ManagedAnnotationValue = "true"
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
// list or map is managed as a whole: entries missing from it are removed.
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

// Service is a Tailscale Service as stored by the API. Updates start from the
// stored value so that fields taildef does not manage, such as the assigned
// addresses, are written back unchanged.
type Service struct {
	Name        string
	DisplayName string
	Addrs       []string
	Comment     string
	Annotations map[string]string
	Ports       []string
	Tags        []string
}

// Managed reports whether taildef has written this service.
func (s Service) Managed() bool {
	return s.Annotations[ManagedAnnotation] == ManagedAnnotationValue
}

// Policy is the policy file exactly as stored, with the ETag of that version.
type Policy struct {
	HuJSON string
	ETag   string
}

// API is the subset of the Tailscale API that taildef uses. Every call is
// scoped to one tailnet.
type API interface {
	Policy(ctx context.Context) (Policy, error)
	// ValidatePolicy checks the policy and runs its tests on the server
	// without storing it.
	ValidatePolicy(ctx context.Context, hujson string) error
	// SetPolicy stores the policy if the stored version still has the given
	// ETag, and returns ErrPolicyConflict otherwise.
	SetPolicy(ctx context.Context, hujson, etag string) error

	Settings(ctx context.Context) (Settings, error)
	UpdateSettings(ctx context.Context, patch Settings) error

	// The DNS settings are read one by one, so that a configuration that
	// manages some of them needs no access to the others.
	MagicDNS(ctx context.Context) (bool, error)
	Nameservers(ctx context.Context) ([]string, error)
	SearchPaths(ctx context.Context) ([]string, error)
	SplitDNS(ctx context.Context) (map[string][]string, error)
	SetMagicDNS(ctx context.Context, on bool) error
	SetNameservers(ctx context.Context, nameservers []string) error
	SetSearchPaths(ctx context.Context, searchPaths []string) error
	// UpdateSplitDNS sets the nameservers of the given domains. A nil list
	// removes the domain. Domains not mentioned are left unchanged.
	UpdateSplitDNS(ctx context.Context, patch map[string][]string) error

	Contacts(ctx context.Context) (Contacts, error)
	SetContact(ctx context.Context, kind, email string) error

	Services(ctx context.Context) ([]Service, error)
	PutService(ctx context.Context, svc Service) error
	DeleteService(ctx context.Context, name string) error
}
