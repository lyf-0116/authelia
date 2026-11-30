// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestNewAccessControlQuery(t *testing.T) {
	testCases := []struct {
		name     string
		have     [][]schema.AccessControlRuleQuery
		expected []AccessControlQuery
		matches  [][]Object
	}{
		{
			"ShouldSkipInvalidTypeEqual",
			[][]schema.AccessControlRuleQuery{
				{
					{Operator: operatorEqual, Key: "example", Value: 1},
				},
			},
			[]AccessControlQuery{{Rules: []ObjectMatcher(nil)}},
			[][]Object{{{}}},
		},
		{
			"ShouldSkipInvalidTypePattern",
			[][]schema.AccessControlRuleQuery{
				{
					{Operator: operatorPattern, Key: "example", Value: 1},
				},
			},
			[]AccessControlQuery{{Rules: []ObjectMatcher(nil)}},
			[][]Object{{{}}},
		},
		{
			"ShouldSkipInvalidOperator",
			[][]schema.AccessControlRuleQuery{
				{
					{Operator: "nop", Key: "example", Value: 1},
				},
			},
			[]AccessControlQuery{{Rules: []ObjectMatcher(nil)}},
			[][]Object{{{}}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := NewAccessControlQuery(tc.have)
			assert.Equal(t, tc.expected, actual)

			for i, rule := range actual {
				for _, object := range tc.matches[i] {
					assert.True(t, rule.IsMatch(object))
				}
			}
		})
	}
}

func TestAccessControlQueryMatcherAllValues(t *testing.T) {
	testCases := []struct {
		name     string
		matcher  ObjectMatcher
		rawQuery string
		expected bool
	}{
		{"ShouldMatchEqualEveryValue", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: true}, "x=true&x=true", true},
		{"ShouldNotMatchEqualWhenLaterValueDiffers", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: true}, "x=true&x=false", false},
		{"ShouldNotMatchEqualWhenMiddleValueDiffers", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: true}, "x=true&x=false&x=true", false},
		{"ShouldNotMatchNotEqualWhenAnyValueMatches", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: false}, "x=false&x=true", false},
		{"ShouldMatchNotEqualWhenNoValueMatches", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: false}, "x=false&x=false", true},
		{"ShouldMatchPatternEveryValue", &AccessControlQueryMatcherPattern{key: "x", pattern: regexp.MustCompile(`^(true|false)$`), match: true}, "x=true&x=true", true},
		{"ShouldNotMatchPatternWhenAnyValueDiffers", &AccessControlQueryMatcherPattern{key: "x", pattern: regexp.MustCompile(`^(true|false)$`), match: true}, "x=true&x=other", false},
		{"ShouldNotMatchNotPatternWhenAnyValueMatches", &AccessControlQueryMatcherPattern{key: "x", pattern: regexp.MustCompile(`^(true|false)$`), match: false}, "x=other&x=true", false},
		{"ShouldMatchNotPatternWhenNoValueMatches", &AccessControlQueryMatcherPattern{key: "x", pattern: regexp.MustCompile(`^(true|false)$`), match: false}, "x=other&x=other", true},
		{"ShouldMatchEqualWithUnrelatedRepeatedKey", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: true}, "x=true&tag=a&tag=b", true},
		{"ShouldNotMatchPresentWithRepeatedKey", &AccessControlQueryMatcherPresent{key: "x", present: true}, "x=true&x=false", false},
		{"ShouldNotMatchAbsentWithRepeatedKey", &AccessControlQueryMatcherPresent{key: "x", present: false}, "x=true&x=false", false},
		{"ShouldNotMatchEqualWithMalformedQuery", &AccessControlQueryMatcherEqual{key: "x", value: "true", equal: true}, "x=true&tag=%zz", false},
		{"ShouldNotMatchAbsentWithMalformedQuery", &AccessControlQueryMatcherPresent{key: "x", present: false}, "tag=%zz", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			object := Object{URL: &url.URL{RawQuery: tc.rawQuery}}

			assert.Equal(t, tc.expected, tc.matcher.IsMatch(object))
		})
	}
}
