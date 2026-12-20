package model

import (
	"time"
)

const AccessContextVersion = 5

type SqlScope struct {
	Where string
	Args  []any
}

type ResourceFilter struct {
	Selector string            `json:"selector,omitempty"`
	KeyMap   map[string]string `json:"key_map"`
}

type PolicyAccessRecord struct {
	URN            string            `json:"urn"`
	Scope          string            `json:"scope"`
	Method         string            `json:"method,omitempty"`
	ResourceFilter *ResourceFilter   `json:"resource_filter,omitempty"`
	RowConstraints map[string]string `json:"row_constraints,omitempty"`
	PathParameters map[string]int    `json:"path_parameters,omitempty"`
}

type AccessGrantSet struct {
	AllowResourceURNs []string
	DenyResourceURNs  []string
	Policies          []PolicyAccessRecord
}

type AccessContext struct {
	Version           int                  `json:"version"`
	PrincipalID       string               `json:"principal_id"`
	Action            string               `json:"action"`
	ResourceURN       string               `json:"resource_urn"`
	AllowResourceURNs []string             `json:"allow_resource_urns"`
	DenyResourceURNs  []string             `json:"deny_resource_urns"`
	Policies          []PolicyAccessRecord `json:"policies"`
	PolicyRevision    uint64               `json:"policy_revision"`
	IssuedAtEpochSec  uint64               `json:"issued_at_epoch_seconds"`
	ExpiresAtEpochSec uint64               `json:"expires_at_epoch_seconds"`
}

func NewAccessContext(
	principalID string,
	action string,
	resourceURN string,
	allowResourceURNs []string,
	denyResourceURNs []string,
	policyRevision uint64,
	ttl time.Duration,
	policy ...PolicyAccessRecord,
) AccessContext {
	now := uint64(time.Now().Unix())
	return AccessContext{
		Version: AccessContextVersion, PrincipalID: principalID, Action: action, ResourceURN: resourceURN,
		AllowResourceURNs: allowResourceURNs, DenyResourceURNs: denyResourceURNs,
		Policies: policy, PolicyRevision: policyRevision, IssuedAtEpochSec: now,
		ExpiresAtEpochSec: now + uint64(ttl/time.Second),
	}
}

type RequestAccess struct {
	PrincipalID string
	Action      string
	ResourceURN string
	Grants      AccessGrantSet
}

func (c AccessContext) GrantSet() AccessGrantSet {
	return AccessGrantSet{
		AllowResourceURNs: append([]string(nil), c.AllowResourceURNs...),
		DenyResourceURNs:  append([]string(nil), c.DenyResourceURNs...),
		Policies:          append([]PolicyAccessRecord(nil), c.Policies...),
	}
}

func (c AccessContext) RequestAccess() RequestAccess {
	return RequestAccess{
		PrincipalID: c.PrincipalID, Action: c.Action, ResourceURN: c.ResourceURN, Grants: c.GrantSet(),
	}
}

type SegmentMap struct {
	Kind  SegmentKind
	Value string
}

type PathMap struct {
	Kind  PathKind
	Value string
}

type ResourceSQLMapping struct {
	Service SegmentMap
	Tenant  SegmentMap
	Region  SegmentMap
	Path    []PathMap
}

type URNPattern struct {
	Partition    string
	Service      string
	ResourceType string
	Path         []string
}

type SegmentKind int

const (
	SegmentConstant SegmentKind = iota
	SegmentColumn
)

type PathKind int

const (
	PathLiteral PathKind = iota
	PathColumn
	PathRemainderColumn
)

func EmptyAccessGrantSet() AccessGrantSet {
	return AccessGrantSet{AllowResourceURNs: []string{}, DenyResourceURNs: []string{}, Policies: []PolicyAccessRecord{}}
}

func ConstSegment(value string) SegmentMap {
	return SegmentMap{Kind: SegmentConstant, Value: value}
}

func ColumnSegment(name string) SegmentMap {
	return SegmentMap{Kind: SegmentColumn, Value: name}
}

func LiteralPath(value string) PathMap {
	return PathMap{Kind: PathLiteral, Value: value}
}

func ColumnPath(name string) PathMap {
	return PathMap{Kind: PathColumn, Value: name}
}

func RemainderColumnPath(name string) PathMap {
	return PathMap{Kind: PathRemainderColumn, Value: name}
}
