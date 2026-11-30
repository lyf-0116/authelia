// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"fmt"
	"regexp"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

// NewAccessControlQuery creates a new AccessControlQuery rule type.
func NewAccessControlQuery(config [][]schema.AccessControlRuleQuery) (rules []AccessControlQuery) {
	if len(config) == 0 {
		return nil
	}

	for i := 0; i < len(config); i++ {
		var rule []ObjectMatcher

		for j := 0; j < len(config[i]); j++ {
			subRule, err := NewAccessControlQueryObjectMatcher(config[i][j])
			if err != nil {
				continue
			}

			rule = append(rule, subRule)
		}

		rules = append(rules, AccessControlQuery{Rules: rule})
	}

	return rules
}

// AccessControlQuery represents an ACL query args rule.
type AccessControlQuery struct {
	Rules []ObjectMatcher
}

// IsMatch returns true if this rule matches the object.
func (acq AccessControlQuery) IsMatch(object Object) (isMatch bool) {
	for _, rule := range acq.Rules {
		if !rule.IsMatch(object) {
			return false
		}
	}

	return true
}

// NewAccessControlQueryObjectMatcher creates a new ObjectMatcher rule type from a schema.AccessControlRuleQuery.
func NewAccessControlQueryObjectMatcher(rule schema.AccessControlRuleQuery) (matcher ObjectMatcher, err error) {
	switch rule.Operator {
	case operatorPresent, operatorAbsent:
		return &AccessControlQueryMatcherPresent{key: rule.Key, present: rule.Operator == operatorPresent}, nil
	case operatorEqual, operatorNotEqual:
		if value, ok := rule.Value.(string); ok {
			return &AccessControlQueryMatcherEqual{key: rule.Key, value: value, equal: rule.Operator == operatorEqual}, nil
		} else {
			return nil, fmt.Errorf("rule value is not a string and is instead %T", rule.Value)
		}
	case operatorPattern, operatorNotPattern:
		if pattern, ok := rule.Value.(*regexp.Regexp); ok {
			return &AccessControlQueryMatcherPattern{key: rule.Key, pattern: pattern, match: rule.Operator == operatorPattern}, nil
		} else {
			return nil, fmt.Errorf("rule value is not a *regexp.Regexp and is instead %T", rule.Value)
		}
	default:
		return nil, fmt.Errorf("invalid operator: %s", rule.Operator)
	}
}

// AccessControlQueryMatcherEqual is a rule type that checks the equality of a query parameter.
type AccessControlQueryMatcherEqual struct {
	key, value string
	equal      bool
}

// IsMatch returns true if this rule matches the object.
func (acl AccessControlQueryMatcherEqual) IsMatch(object Object) (isMatch bool) {
	values, exists, valid := object.queryValuesForKey(acl.key)
	if !valid {
		return false
	}

	if !exists {
		return (acl.value == "") == acl.equal
	}

	if len(values) == 0 {
		values = []string{""}
	}

	for _, value := range values {
		if (value == acl.value) != acl.equal {
			return false
		}
	}

	return true
}

// AccessControlQueryMatcherPresent is a rule type that checks the presence of a query parameter.
type AccessControlQueryMatcherPresent struct {
	key     string
	present bool
}

// IsMatch returns true if this rule matches the object.
func (acl AccessControlQueryMatcherPresent) IsMatch(object Object) (isMatch bool) {
	_, exists, valid := object.queryValuesForKey(acl.key)
	if !valid {
		return false
	}

	switch {
	case acl.present:
		return exists
	default:
		return !exists
	}
}

// AccessControlQueryMatcherPattern is a rule type that checks a query parameter against regex.
type AccessControlQueryMatcherPattern struct {
	key     string
	pattern *regexp.Regexp
	match   bool
}

// IsMatch returns true if this rule matches the object.
func (acl AccessControlQueryMatcherPattern) IsMatch(object Object) (isMatch bool) {
	values, exists, valid := object.queryValuesForKey(acl.key)
	if !valid {
		return false
	}

	if !exists || len(values) == 0 {
		values = []string{""}
	}

	for _, value := range values {
		if acl.pattern.MatchString(value) != acl.match {
			return false
		}
	}

	return true
}
