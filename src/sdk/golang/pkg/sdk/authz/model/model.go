package model

import (
	"time"
)

const AccessContextVersion = 4

type SqlScope struct {
	Where string
	Args  []any
}

type ResourceFilter struct {
	Table    string            `json:"table"`
	FieldMap map[string]string `json:"field_map"`
}

type EntitlementAccessRecord struct {
	URN            string          `json:"urn"`
	Scope          string          `json:"scope"`
	Method         string          `json:"method,omitempty"`
	ResourceFilter *ResourceFilter `json:"resource_filter,omitempty"`
}

type AccessGrantSet struct {
	AllowResourceURNs []string
	DenyResourceURNs  []string
	Entitlement       []EntitlementAccessRecord
}

type AccessContext struct {
	Version           int                       `json:"version"`
	PrincipalID       string                    `json:"principal_id"`
	Action            string                    `json:"action"`
	ResourceURN       string                    `json:"resource_urn"`
	AllowResourceURNs []string                  `json:"allow_resource_urns"`
	DenyResourceURNs  []string                  `json:"deny_resource_urns"`
	Entitlement       []EntitlementAccessRecord `json:"entitlement"`
	PolicyRevision    uint64                    `json:"policy_revision"`
	IssuedAtEpochSec  uint64                    `json:"issued_at_epoch_seconds"`
	ExpiresAtEpochSec uint64                    `json:"expires_at_epoch_seconds"`
}

func NewAccessContext(
	principalID string,
	action string,
	resourceURN string,
	allowResourceURNs []string,
	denyResourceURNs []string,
	policyRevision uint64,
	ttl time.Duration,
	entitlement ...EntitlementAccessRecord,
) AccessContext {
	now := uint64(time.Now().Unix())
	return AccessContext{
		Version: AccessContextVersion, PrincipalID: principalID, Action: action, ResourceURN: resourceURN,
		AllowResourceURNs: allowResourceURNs, DenyResourceURNs: denyResourceURNs,
		Entitlement: entitlement, PolicyRevision: policyRevision, IssuedAtEpochSec: now,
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
		Entitlement:       append([]EntitlementAccessRecord(nil), c.Entitlement...),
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
	Partition string
	Region    string
	Service   string
	Project   string
	Path      []string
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
	return AccessGrantSet{AllowResourceURNs: []string{}, DenyResourceURNs: []string{}, Entitlement: []EntitlementAccessRecord{}}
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
