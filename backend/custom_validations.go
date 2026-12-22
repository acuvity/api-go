package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"maps"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"
	"time"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"github.com/globalsign/mgo/bson"
	"github.com/gobwas/glob"
	"github.com/robfig/cron/v3"
	a3sapi "go.acuvity.ai/a3s/pkgs/api"

	"go.acuvity.ai/aculib/cryptoutil"
	"go.acuvity.ai/elemental"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

const (
	maxLogoBytes  = 56 * 1024
	maxLogoPixels = 4 * 1024 * 1024
	minLogoHeight = 24
)

// MaxApprovalRequestTTL is the longest an approval request can stay pending.
const MaxApprovalRequestTTL = 7 * 24 * time.Hour

// ValidateApprovalRequest checks that a request expires at most
// MaxApprovalRequestTTL after its creation, or from now while it is created.
func ValidateApprovalRequest(request *ApprovalRequest) error {

	if request.ExpirationTime.IsZero() {
		return nil
	}

	created := request.CreateTime
	if created.IsZero() {
		created = time.Now()
	}

	if request.ExpirationTime.After(created.Add(MaxApprovalRequestTTL)) {
		return makeErr("expirationTime", fmt.Sprintf("Attribute 'expirationTime' must be at most %s after the creation", MaxApprovalRequestTTL))
	}

	return nil
}

func ValidateDeployment(deployment *Deployment) error {

	if len(deployment.Capabilities) == 0 {
		return makeErr("capabilities", "at least one capability is required")
	}

	hasDiscovery := false
	for _, c := range deployment.Capabilities {
		switch CapabilityName(c) {
		case CapabilityGateway:
		case CapabilityDiscovery:
			hasDiscovery = true
		default:
			return makeErr("capabilities", fmt.Sprintf("unknown capability '%s'", c))
		}
	}

	if hasDiscovery && deployment.DiscoveryConfiguration == nil {
		return makeErr("discoveryConfiguration", "discoveryConfiguration must be defined if 'Discovery' is one of the deployment's capabilities")
	}
	if !hasDiscovery && deployment.DiscoveryConfiguration != nil {
		return makeErr("discoveryConfiguration", "discoveryConfiguration must not be defined unless 'Discovery' is one of the deployment's capabilities")
	}

	seenNS := make(map[string]struct{}, len(deployment.K8sNamespaceMappings))
	wildcards := 0

	for i, m := range deployment.K8sNamespaceMappings {
		if m == nil {
			continue
		}

		if m.K8sNamespace == "*" {
			wildcards++
			if wildcards > 1 {
				return makeErr(fmt.Sprintf("k8sNamespaceMappings/%d/k8sNamespace", i), "at most one wildcard (*) entry is allowed")
			}
		}

		if _, ok := seenNS[m.K8sNamespace]; ok {
			return makeErr(fmt.Sprintf("k8sNamespaceMappings/%d/k8sNamespace", i), fmt.Sprintf("duplicate k8sNamespace '%s'", m.K8sNamespace))
		}
		seenNS[m.K8sNamespace] = struct{}{}
	}

	return nil
}

// ValidateURL validates the given value is a correct url with any scheme.
func ValidateURL(attribute string, u string) error {

	if u == "" {
		return nil
	}

	uu, err := url.Parse(u)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("invalid url: %s", err))
	}

	if uu.Scheme == "" {
		return makeErr(attribute, "invalid url: missing scheme")
	}

	if uu.Hostname() == "" {
		return makeErr(attribute, "invalid url: missing hostname")
	}

	return nil
}

func validateLogo(attribute string, dataURL string) error {
	if dataURL == "" {
		return nil
	}

	const maxEncodedSize = 76460 // base64.StdEncoding.EncodedLen(56 * 1024)
	const maxDataURLSize = maxEncodedSize + len("data:image/jpeg;base64,")
	if len(dataURL) > maxDataURLSize {
		return makeErr(attribute, "logo image must be 56 KiB or smaller")
	}

	header, payload, ok := strings.Cut(dataURL, ",")
	if !ok {
		return makeErr(attribute, "logo must be a base64-encoded PNG, JPEG, or GIF data URL")
	}

	var expectedFormat string
	switch header {
	case "data:image/png;base64":
		expectedFormat = "png"
	case "data:image/jpeg;base64":
		expectedFormat = "jpeg"
	case "data:image/gif;base64":
		expectedFormat = "gif"
	default:
		return makeErr(attribute, "logo must be a base64-encoded PNG, JPEG, or GIF data URL")
	}

	if len(payload) > maxEncodedSize {
		return makeErr(attribute, "logo image must be 56 KiB or smaller")
	}
	if strings.ContainsAny(payload, "\r\n") {
		return makeErr(attribute, "logo must contain valid base64 image data")
	}

	imageBytes, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil {
		return makeErr(attribute, "logo must contain valid base64 image data")
	}
	if len(imageBytes) > maxLogoBytes {
		return makeErr(attribute, "logo image must be 56 KiB or smaller")
	}

	config, format, err := image.DecodeConfig(bytes.NewReader(imageBytes))
	if err != nil {
		return makeErr(attribute, "logo must contain a valid PNG, JPEG, or GIF image")
	}
	if format != expectedFormat {
		return makeErr(attribute, "logo MIME type does not match its image format")
	}
	if config.Width <= 0 || config.Height <= 0 ||
		int64(config.Width)*int64(config.Height) > maxLogoPixels {
		return makeErr(attribute, "logo image dimensions are too large")
	}
	if config.Height < minLogoHeight {
		return makeErr(attribute, fmt.Sprintf("logo image must be at least %d pixels tall", minLogoHeight))
	}

	_, decodedFormat, err := image.Decode(bytes.NewReader(imageBytes))
	if err != nil || decodedFormat != expectedFormat {
		return makeErr(attribute, "logo must contain a valid PNG, JPEG, or GIF image")
	}

	return nil
}

// ValidateURLs validates the given value is a list of correct urls with any scheme.
func ValidateURLs(attribute string, u []string) error {

	for i := range len(u) {
		if err := ValidateURL(attribute, u[i]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateWebSchemeURL validates that the given url uses a web scheme (http, https, ws, wss).
// Intended to be paired with $url: $url validates structure, $webscheme validates the scheme.
func ValidateWebSchemeURL(attribute string, u string) error {

	if u == "" {
		return nil
	}

	uu, err := url.Parse(u)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("invalid url: %s", err))
	}

	switch uu.Scheme {
	case "http", "https", "ws", "wss":
	default:
		return makeErr(attribute, fmt.Sprintf("invalid url: invalid scheme '%s'. Must be 'http', 'https', 'ws' or 'wss'", uu.Scheme))
	}

	return nil
}

// ValidateWebSchemeURLs validates that the given urls use a web scheme (http, https, ws, wss).
// Intended to be paired with $urls.
func ValidateWebSchemeURLs(attribute string, u []string) error {

	for i := range len(u) {
		if err := ValidateWebSchemeURL(attribute, u[i]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDuration validates the time.Duration input.
func ValidateDuration(attribute string, duration string) error {
	if duration == "" {
		return nil
	}
	_, err := time.ParseDuration(duration)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must be valid duration (example: 1h or 30s)", attribute))
	}

	return nil
}

// ValidateEmail validates an emails.
func ValidateEmail(attribute string, email string) error {

	if email == "" {
		return nil
	}

	if _, err := mail.ParseAddress(email); err != nil {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains invalid email '%s'", attribute, email))
	}

	return nil
}

// ValidateEmails validates the list of emails.
func ValidateEmails(attribute string, emails []string) error {

	if len(emails) == 0 {
		return nil
	}

	for i, email := range emails {
		if email == "" {
			return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains an empty email at index %d", attribute, i))
		}

		if err := ValidateEmail(attribute, email); err != nil {
			return err
		}
	}

	return nil
}

// toolLabels is the fixed set of tool classification labels that are assigned to
// a tool, independent of any hints a server itself may claim through MCP protocol
// annotations (see MCPToolAnnotations).
var toolLabels = map[string]struct{}{
	"AccessSecrets":            {},
	"AdminIdentity":            {},
	"CommunicateExternal":      {},
	"CrossSystemOrchestration": {},
	"Discovery":                {},
	"ExecuteCode":              {},
	"FinancialLegal":           {},
	"NetworkOpenWorld":         {},
	"ReadInternal":             {},
	"ReadPublic":               {},
	"ReadSensitive":            {},
	"WriteAdditive":            {},
	"WriteDestructive":         {},
	"WriteMutating":            {},
}

// ValidateToolLabels validates that each label is one of the known tool
// classification labels, with no duplicates.
func ValidateToolLabels(attribute string, labels []string) error {

	seen := make(map[string]struct{}, len(labels))
	for i, l := range labels {
		if _, ok := toolLabels[l]; !ok {
			return makeErr(fmt.Sprintf("%s/%d", attribute, i), fmt.Sprintf("'%s' is not a known tool label", l))
		}
		if _, ok := seen[l]; ok {
			return makeErr(fmt.Sprintf("%s/%d", attribute, i), fmt.Sprintf("duplicate label '%s'", l))
		}
		seen[l] = struct{}{}
	}

	return nil
}

// ValidateClientTokenValidity validates the client token is a correct duration and does not exceed 1y.
func ValidateClientTokenValidity(attribute string, duration string) error {

	v, err := time.ParseDuration(duration)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must be valid duration (example: 1h or 30s)", attribute))
	}

	if v > 8760*time.Hour {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must be not exceed 1y (8760h)", attribute))
	}

	return nil
}

// ValidateTagsExpression validates an [][]string is a valid tag expression.
func ValidateTagsExpression(attribute string, expression [][]string) error {

	for _, tags := range expression {

		if len(tags) == 0 {
			return makeErr(attribute, "Empty tag expression condition not allowed")
		}

		for _, tag := range tags {

			if err := ValidateTag(attribute, tag); err != nil {
				return err
			}
		}
	}

	return nil
}

// ValidateApproverClaims validates that the approver claims contain at least
// one condition. The content of the conditions is validated by
// ValidateTagsExpression.
func ValidateApproverClaims(attribute string, claims [][]string) error {

	if len(claims) == 0 {
		return makeErr(attribute, "At least one claims condition is required")
	}

	return nil
}

var tagRegex = regexp.MustCompile(`^[^= ]+=.+`)

// ValidateTag validates a single tag.
func ValidateTag(attribute string, tag string) error {

	if strings.TrimSpace(tag) != tag {
		return makeErr(attribute, fmt.Sprintf("'%s' must not contain any leading or trailing spaces", tag))
	}

	if len([]byte(tag)) >= 1024 {
		return makeErr(attribute, fmt.Sprintf("'%s' must be less than 1024 bytes", tag))
	}

	if !tagRegex.MatchString(tag) {
		return makeErr(attribute, fmt.Sprintf("'%s' must contain at least one '=' symbol separating two valid words", tag))
	}

	return nil
}

// ValidateContentPolicy validates the entire content policy object.
func ValidateContentPolicy(contentPolicy *ContentPolicy) error {

	// moderations is deprecated and no longer stored: reject it rather than
	// silently creating a policy without moderations.
	if len(contentPolicy.Moderations) > 0 {
		return makeErr("moderations", "'moderations' is no longer supported: use 'request' and 'response'")
	}

	if err := validateModerations("request", contentPolicy.Request, false); err != nil {
		return err
	}

	return validateModerations("response", contentPolicy.Response, true)
}

// validateModerations validates the moderations of one direction of a content
// policy. attribute is the path of the list, used in the errors.
func validateModerations(attribute string, moderations []*Moderation, response bool) error {

	index := 0
	for i, moderation := range moderations {

		// Apex cannot ask anyone on a response, the user to confirm a warning or
		// an approver to approve: it can only let it through or stop it.
		if response && (moderation.Action == ModerationActionWarn || moderation.Action == ModerationActionRequireApproval) {
			return makeErr(fmt.Sprintf("%s/%d/action", attribute, i), fmt.Sprintf("'%s' cannot be used on response moderations", moderation.Action))
		}

		if moderation.Action == ModerationActionNone && !moderation.Redact && strings.TrimSpace(moderation.AlertDefinition) == "" {
			return makeErr(fmt.Sprintf("%s/%d", attribute, i), "Each moderation must have at least one option enabled: Alert, Redact, or Action")
		}

		if err := ValidateToolMisalignmentExploit(moderation, fmt.Sprintf("%s/%d", attribute, i)); err != nil {
			return err
		}

		for j, predicate := range moderation.Predicates {
			if predicate.Key == PredicateKeyMCPAttacks {
				return makeErr(fmt.Sprintf("%s/%d/predicates/%d/key", attribute, i, j), "'MCPAttacks' can only be used in threat definitions")
			}
			if _, ok := accessOnlyPredicateKeys[predicate.Key]; ok {
				return makeErr(fmt.Sprintf("%s/%d/predicates/%d/key", attribute, i, j), fmt.Sprintf("'%s' can only be used in access policies", predicate.Key))
			}
			if predicate.Key == PredicateKeyTools && response {
				return makeErr(fmt.Sprintf("%s/%d/predicates/%d/key", attribute, i, j), "'Tools' can only be used on request moderations")
			}
			if predicate.Key == PredicateKeyTokenUsage && !response {
				return makeErr(fmt.Sprintf("%s/%d/predicates/%d/key", attribute, i, j), "'TokenUsage' can only be used on response moderations")
			}
		}

		if moderation.Redact {
			var hasRedactedValue bool
			for j, predicate := range moderation.Predicates {
				if predicate.Key != PredicateKeyKeywords && predicate.Key != PredicateKeyPIIs && predicate.Key != PredicateKeySecrets && predicate.Key != PredicateKeyCustomDataTypes && predicate.Key != PredicateKeyDLP {
					continue
				}
				if predicate.Operator == PredicateOperatorEqualsOrGreaterThan {
					return makeErr(fmt.Sprintf("%s/%d/predicates/%d", attribute, i, j), fmt.Sprintf("Cannot pair %s '%s' with redaction; use '%s' or '%s' instead",
						predicate.Key, predicate.Operator, PredicateOperatorAny, PredicateOperatorNotEmpty,
					))
				}
				hasRedactedValue = true
				index = j
				break
			}
			if !hasRedactedValue {
				return makeErr(fmt.Sprintf("%s/%d/predicates/%d", attribute, i, index), "'Redact' must have at least one keyword, PII, CDT, secret or DLP tied to it")
			}
		}

		if moderation.Action == ModerationActionRequireApproval {
			if moderation.Approver != ModerationApproverAdmin && moderation.Approver != ModerationApproverUser {
				return makeErr(fmt.Sprintf("moderations/%d/approver", i), "'Approver' must be 'Admin' or 'User' when 'Action' is 'RequireApproval'")
			}
			if moderation.Approver == ModerationApproverAdmin && moderation.AlertDefinition == "" {
				return makeErr(fmt.Sprintf("moderations/%d/alertDefinition", i), "'AlertDefinition' is required when 'Action' is 'RequireApproval' and 'Approver' is 'Admin'")
			}
			if moderation.ApprovalMode != ModerationApprovalModeClientInteractive && moderation.ApprovalMode != ModerationApprovalModeClientNonInteractive {
				return makeErr(fmt.Sprintf("moderations/%d/approvalMode", i), "'ApprovalMode' must be 'ClientInteractive' or 'ClientNonInteractive' when 'Action' is 'RequireApproval'")
			}
			if err := ValidateApproverClaims(fmt.Sprintf("%s/%d/approverClaims", attribute, i), moderation.ApproverClaims); err != nil {
				return err
			}
		} else {
			if moderation.Approver != "" && moderation.Approver != ModerationApproverNotApplicable {
				return makeErr(fmt.Sprintf("moderations/%d/approver", i), "'Approver' can only be set when 'Action' is 'RequireApproval'")
			}
			if moderation.ApprovalMode != "" && moderation.ApprovalMode != ModerationApprovalModeNotApplicable {
				return makeErr(fmt.Sprintf("moderations/%d/approvalMode", i), "'ApprovalMode' can only be set when 'Action' is 'RequireApproval'")
			}
			if len(moderation.ApproverClaims) > 0 {
				return makeErr(fmt.Sprintf("moderations/%d/approverClaims", i), "'ApproverClaims' can only be set when 'Action' is 'RequireApproval'")
			}
		}

		if moderation.Action == ModerationActionWarn && strings.ReplaceAll(moderation.Message, " ", "") == "" {
			return makeErr(fmt.Sprintf("%s/%d/message", attribute, i), "'Message' must not be empty when 'Action' is 'Warn'")
		}

		if moderation.Action == ModerationActionBlock && strings.ReplaceAll(moderation.Message, " ", "") == "" {
			return makeErr(fmt.Sprintf("%s/%d/message", attribute, i), "'Message' must not be empty when 'Action' is 'Block'")
		}
	}

	return nil
}

// ValidateThreatDefinition validates the entire threat definition object.
func ValidateThreatDefinition(threatDefinition *ThreatDefinition) error {

	allowedMatchKeys := map[PredicateKeyValue]struct{}{
		PredicateKeyDLP:         {},
		PredicateKeyExploits:    {},
		PredicateKeyKeywords:    {},
		PredicateKeyLanguages:   {},
		PredicateKeyMalcontents: {},
		PredicateKeyMCPAttacks:  {},
		PredicateKeyPIIs:        {},
		PredicateKeySecrets:     {},
	}

	for i, predicate := range threatDefinition.Match {
		if _, ok := allowedMatchKeys[predicate.Key]; !ok {
			return makeErr(
				fmt.Sprintf("match/%d/key", i),
				"Threat definition 'match' only supports keys 'DLP', 'Exploits', 'Keywords', 'Languages', 'Malcontents', 'MCPAttacks', 'PIIs', and 'Secrets'",
			)
		}
	}

	return nil
}

// ValidateAccessPolicy validates the entire access policy object.
func ValidateAccessPolicy(accessPolicy *AccessPolicy) error {

	if accessPolicy.Action == AccessPolicyActionAllow && accessPolicy.AlertDefinition != "" {
		return makeErr("alertDefinition", fmt.Sprintf("you cannot set an alert definition if the access decision is '%s'", accessPolicy.Action))
	}

	if (accessPolicy.Action == AccessPolicyActionDeny || accessPolicy.Action == AccessPolicyActionRedirect) && len(accessPolicy.ContentPolicies) != 0 {
		return makeErr("contentPolicies", fmt.Sprintf("you cannot set content policies if the access decision is '%s'", accessPolicy.Action))
	}

	if accessPolicy.Action == AccessPolicyActionRedirect && accessPolicy.RedirectMessage == "" {
		return makeErr("redirectMessage", fmt.Sprintf("you must set 'redirectMessage' if the access decision is '%s'", accessPolicy.Action))
	}

	matches := make(map[string]struct{}, len(accessPolicy.ContentPolicies))
	for i, cpol := range accessPolicy.ContentPolicies {
		if _, ok := matches[cpol]; !ok {
			matches[cpol] = struct{}{}
			continue
		}
		return makeErr(fmt.Sprintf("contentPolicies/%d", i), fmt.Sprintf("you cannot have duplicate content policies applied ('%s')", cpol))
	}

	seenPredicates := make(map[[2]string]struct{}, len(accessPolicy.Match))
	valueOverlapPredicates := make(map[[2]string]map[any]struct{}, len(accessPolicy.Match))
	oppositePredicateOperators := map[PredicateOperatorValue]PredicateOperatorValue{
		PredicateOperatorEmpty:     PredicateOperatorNotEmpty,
		PredicateOperatorNotEmpty:  PredicateOperatorEmpty,
		PredicateOperatorAny:       PredicateOperatorNotAny,
		PredicateOperatorNotAny:    PredicateOperatorAny,
		PredicateOperatorEquals:    PredicateOperatorNotEquals,
		PredicateOperatorNotEquals: PredicateOperatorEquals,
	}
	for i, criteria := range accessPolicy.Match {

		if criteria.Key == PredicateKeyMCPAttacks {
			return makeErr(fmt.Sprintf("match/%d/key", i), "'MCPAttacks' can only be used in threat definitions")
		}

		if criteria.Key == PredicateKeyTokenUsage {
			return makeErr(fmt.Sprintf("match/%d/key", i), "'TokenUsage' can only be used in content policies")
		}

		if criteria.Key == PredicateKeyMCPScope && accessPolicy.Action != AccessPolicyActionAllow {
			scopes, err := DecodeMCPServerScopes(criteria.Values)
			if err != nil {
				return makeErr(fmt.Sprintf("match/%d/values", i), "Key 'MCPScope' only supports MCP server scopes as values")
			}
			for j, scope := range scopes {
				for k, tool := range scope.Tools {
					if tool == nil || len(tool.Arguments) == 0 {
						continue
					}
					return makeErr(
						fmt.Sprintf("match/%d/values/%d/tools/%d/arguments", i, j, k),
						fmt.Sprintf("you cannot condition tool arguments if the access decision is '%s'", accessPolicy.Action),
					)
				}
			}
		}

		keyop := [2]string{string(criteria.Key), string(criteria.Operator)}
		if _, ok := seenPredicates[keyop]; !ok {
			seenPredicates[keyop] = struct{}{}
		} else {
			return makeErr(fmt.Sprintf("match/%d", i), fmt.Sprintf("'%s' cannot have multiple entries for the same operator '%s'", criteria.Key, criteria.Operator))
		}

		switch criteria.Operator {
		case PredicateOperatorAny, PredicateOperatorNotAny, PredicateOperatorEquals, PredicateOperatorNotEquals:
			// Check value overlap for operators that support values
			oppositeOperator := oppositePredicateOperators[criteria.Operator]
			currentKeyOp := keyop
			oppositeKeyOp := [2]string{string(criteria.Key), string(oppositeOperator)}

			currentValues, ok := valueOverlapPredicates[currentKeyOp]
			if !ok {
				currentValues = map[any]struct{}{}
				valueOverlapPredicates[currentKeyOp] = currentValues
			}

			oppositeValues := valueOverlapPredicates[oppositeKeyOp]
			for j, value := range criteria.Values {
				key, err := overlapKey(criteria.Key, value)
				if err != nil {
					return makeErr(fmt.Sprintf("match/%d/values/%d", i, j), err.Error())
				}
				if _, ok := oppositeValues[key]; ok {
					// Ensure consistent operator order in error message
					op1, op2 := criteria.Operator, oppositeOperator
					if criteria.Operator > oppositeOperator {
						op1, op2 = oppositeOperator, criteria.Operator
					}
					return makeErr(fmt.Sprintf("match/%d", i), fmt.Sprintf("'%s' cannot have overlapping values between operators '%s' and '%s': '%v'", criteria.Key, op1, op2, value))
				}
				currentValues[key] = struct{}{}
			}
		case PredicateOperatorEmpty, PredicateOperatorNotEmpty:
			// Check opposite operators (Empty/NotEmpty)
			oppositeOperator := oppositePredicateOperators[criteria.Operator]
			oppositeKeyOp := [2]string{string(criteria.Key), string(oppositeOperator)}
			if _, ok := seenPredicates[oppositeKeyOp]; ok {
				return makeErr(fmt.Sprintf("match/%d", i), fmt.Sprintf("'%s' cannot combine opposite operators '%s' and '%s'", criteria.Key, criteria.Operator, oppositeOperator))
			}
		}
	}

	return nil
}

// ValidateRiskDefinition rejects match predicates using a key other than
// Categories or RiskScore, the only keys the matcher supports, and a
// non-system definition without any, which would match every asset.
func ValidateRiskDefinition(riskDefinition *RiskDefinition) error {

	predicates := 0
	for _, predicate := range riskDefinition.Match {
		if predicate == nil {
			continue
		}
		predicates++
		switch predicate.Key {
		case PredicateKeyCategories, PredicateKeyRiskScore:
		default:
			return makeErr("match", fmt.Sprintf("predicate key '%s' is not supported in a risk definition", predicate.Key))
		}
	}

	if !riskDefinition.System && predicates == 0 {
		return makeErr("match", "At least one condition must be added to define the risk rule")
	}

	return nil
}

// ValidateAccessPolicyTopics validates the topics of an access policy.
func ValidateAccessPolicyTopics(attribute string, forbiddenTopics []string) error {

	for _, topic := range forbiddenTopics {

		if strings.Contains(topic, "<SEP>") {
			return makeErr(attribute, fmt.Sprintf("'%s' can not contain <SEP>", topic))
		}
	}

	return nil
}

// ValidateProvider validates the entire provider objects
func ValidateProvider(provider *Provider) error {

	if provider != nil && strings.HasPrefix(provider.Name, "appc:") {
		return makeErr("name", "provider name must not start with reserved prefix 'appc:'")
	}

	if err := validateLLMType(string(provider.ProviderType), string(provider.LLMType)); err != nil {
		return err
	}

	if provider.RequiresHostOverride && len(provider.Hosts) != 0 {
		return makeErr("hosts", "providers requiring a host override must not define catalog hosts")
	}

	for i, prefix := range provider.ModelPrefixes {

		if prefix == "" {
			return makeErr(fmt.Sprintf("modelPrefixes/%d", i), "model prefix must not be empty")
		}

		// A prefix is matched as a plain leading string, so a wildcard in one
		// would never match anything. Patterns belong in models.
		if strings.ContainsAny(prefix, "*?[{") {
			return makeErr(
				fmt.Sprintf("modelPrefixes/%d", i),
				fmt.Sprintf("model prefix '%s' must not contain wildcards: use models for patterns", prefix),
			)
		}
	}

	for i, model := range provider.Models {

		if model == "" {
			return makeErr(fmt.Sprintf("models/%d", i), "model pattern must not be empty")
		}

		if _, err := glob.Compile(model); err != nil {
			return makeErr(fmt.Sprintf("models/%d", i), fmt.Sprintf("invalid glob pattern: %s", err))
		}
	}

	globs := make([]glob.Glob, 0, len(provider.Hosts))
	for i, h := range provider.Hosts {

		g, err := glob.Compile(h.Name)
		if err != nil {
			return makeErr(fmt.Sprintf("hosts/%d/name", i), fmt.Sprintf("invalid glob pattern: %s", err))
		}

		globs = append(globs, g)
	}

	match := func(h string) bool {

		for _, g := range globs {
			if g.Match(h) {
				return true
			}
		}
		return false
	}

	for i, extractor := range provider.Extractors {

		for j, h := range extractor.Hosts {
			if !match(h) {
				return makeErr(fmt.Sprintf("extractors/%d/hosts/%d", i, j), fmt.Sprintf("extractor host '%s' is not defined in the provider hosts list", h))
			}
		}

		if err := extractor.Validate(); err != nil {
			return err
		}
	}

	for i, mapper := range provider.Mappers {

		for j, h := range mapper.Hosts {
			if !match(h) {
				return makeErr(fmt.Sprintf("mappers/%d/hosts/%d", i, j), fmt.Sprintf("mapper host '%s' is not defined in the provider hosts list", h))
			}
		}

		if err := mapper.Validate(); err != nil {
			return err
		}
	}

	for i, injector := range provider.Injectors {

		for j, h := range injector.Hosts {
			if !match(h) {
				return makeErr(fmt.Sprintf("injectors/%d/hosts/%d", i, j), fmt.Sprintf("injector host '%s' is not defined in the provider hosts list", h))
			}
		}

		if err := injector.Validate(); err != nil {
			return err
		}
	}

	if provider.ErrorTransformer != nil {
		if err := provider.ErrorTransformer.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateAppComponentProvider validates the entire app component provider.
func ValidateAppComponentProvider(provider *AppComponentProvider) error {

	if err := validateLLMType(string(provider.ProviderType), string(provider.LLMType)); err != nil {
		return err
	}

	switch {
	case len(provider.Hosts) == 0 && len(provider.Models) == 0 && len(provider.ModelPrefixes) == 0:
		return makeErr("hosts", "at least one of hosts, models or modelPrefixes must be set")
	case strings.HasPrefix(provider.ProviderRef, "appc:"):
		return makeErr("providerRef", "provider reference must not start with reserved prefix 'appc:'")
	default:
		return nil
	}
}

// validateLLMType validates that LLM providers are an LLM application or an LLM
// API, and that no other provider is. It is shared by providers and app component
// providers. The generated validation rejects any other value.
func validateLLMType(providerType string, llmType string) error {

	isLLM := providerType == string(ProviderProviderTypeLLM)
	isLLMType := llmType == string(ProviderLLMTypeApplication) || llmType == string(ProviderLLMTypeAPI)

	switch {
	case isLLM && !isLLMType:
		return makeErr("LLMType", "LLM providers must set LLMType to 'Application' or 'API'")
	case !isLLM && isLLMType:
		return makeErr("LLMType", "LLMType must be 'NotApplicable' on providers that are not LLMs")
	default:
		return nil
	}
}

// ValidateProviderTeamName validates the entire provider team name
func ValidateProviderTeamName(attribute string, name string) error {
	if name == "UNASSIGNED" {
		return makeErr("name", "'UNASSIGNED' is a reserved name")
	}
	return nil
}

// ValidateProviderTeam validates the entire provider team object.
func ValidateProviderTeam(providerTeam *ProviderTeam) error {

	// Indexed alongside providerTeam.Subject, so a condition and its claim set
	// are always found under the same index.
	subjects := make([]map[string]struct{}, len(providerTeam.Subject))
	for i, tags := range providerTeam.Subject {
		subjects[i] = tagSet(tags)
	}

	// An excluded condition that holds a subset of the claims of a member
	// condition takes back everyone that condition matched, leaving it dead. The
	// useful direction is the opposite one: an excluded condition *more* specific
	// than the member condition it narrows, carving a few users out of it.
	for i, excluded := range providerTeam.ExcludedSubject {

		excludedSet := tagSet(excluded)
		if len(excludedSet) == 0 {
			continue
		}

		for j, subject := range subjects {

			if len(subject) < len(excludedSet) {
				continue
			}

			negated := true
			for tag := range excludedSet {
				if _, ok := subject[tag]; !ok {
					negated = false
					break
				}
			}
			if !negated {
				continue
			}

			if len(subject) == len(excludedSet) {
				return makeErr(
					fmt.Sprintf("excludedSubject/%d", i),
					fmt.Sprintf("condition %s is set both as a member and as an excluded member, so it can never match anyone", formatTagCondition(providerTeam.Subject[j])),
				)
			}

			return makeErr(
				fmt.Sprintf("excludedSubject/%d", i),
				fmt.Sprintf("excluded condition %s takes back everyone matched by member condition %s; it must be more specific", formatTagCondition(excluded), formatTagCondition(providerTeam.Subject[j])),
			)
		}
	}

	return nil
}

// tagSet returns the distinct tags of one condition of a tag expression.
func tagSet(tags []string) map[string]struct{} {

	set := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		set[tag] = struct{}{}
	}

	return set
}

// formatTagCondition renders one condition of a tag expression the way the
// error messages quote it: 'a=1' and 'b=2'.
func formatTagCondition(tags []string) string {

	return "'" + strings.Join(tags, "' and '") + "'"
}

// ValidateExtractor validates the given Extractor.
func ValidateExtractor(extractor *Extractor) error {

	if extractor.Deanonymize && extractor.Anonymization == ExtractorAnonymizationFixedSize {
		return makeErr("Deanonymize", fmt.Sprintf("Anonymization must be VariableSize to enable Deanonymization. got: %s", extractor.Anonymization))
	}

	if extractor.InputStream && extractor.Type == ExtractorTypeOutput {
		return makeErr("inputStream", "InputStream must not be set when Type is Output")
	}

	return nil
}

// ValidateExtractorRef validates the given Extractor.
func ValidateExtractorRef(extractor *ExtractorRef) error {

	if extractor.Ref == "" && extractor.Def == nil {
		return makeErr("ref", "You must set one ref or one def")
	}

	if extractor.Ref != "" && extractor.Def != nil {
		return makeErr("ref", "You must only set either one ref or one def")
	}

	return nil
}

// ValidateFilter validates the given input is an elemental filter.
func ValidateFilter(attribute string, filter string) error {

	if _, err := elemental.NewFilterParser(filter).Parse(); err != nil {
		return makeErr(attribute, fmt.Sprintf("unable to validate filter: %s", err))
	}

	return nil
}

// ValidateObjectIDs validates if the provided list of IDs are valid bson ObjectIDs.
func ValidateObjectIDs(attribute string, ids []string) error {

	for i, id := range ids {
		if id == "" {
			return makeErr(attribute, fmt.Sprintf("empty ID at index %d in list", i))
		}

		if err := ValidateObjectID(attribute, id); err != nil {
			return err
		}
	}

	return nil
}

// ValidateObjectID validates the given ID is a valid bson ObjectID.
func ValidateObjectID(attribute string, id string) error {

	if id == "" {
		return nil
	}

	if !bson.IsObjectIdHex(id) {
		return makeErr(attribute, fmt.Sprintf("invalid object ID '%s'", id))
	}

	return nil
}

// ValidateTrimmed checks if the given property have no leading and trailing spaces.
func ValidateTrimmed(attribute string, value string) error {

	t := strings.TrimSpace(value)

	if t == "" {
		return makeErr(attribute, fmt.Sprintf("%s must not contain just white space.", attribute))
	}

	if t != value {
		return makeErr(attribute, fmt.Sprintf("%s must not contain any leading or trailing spaces.", attribute))
	}

	return nil
}

// overlapKey returns a comparable stand-in for a predicate value, so overlap
// detection works for keys whose values are objects. Tools and their arguments
// are sorted first, so two scopes naming the same ones in a different order
// collide.
func overlapKey(key PredicateKeyValue, value any) (any, error) {

	if value == nil || reflect.TypeOf(value).Comparable() {
		return value, nil
	}

	switch key {

	case PredicateKeyMCPScope:
		if scope, ok := value.(map[string]any); ok {
			if tools, ok := scope["tools"].([]any); ok {

				byPrint := func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) }

				sorted := make([]any, 0, len(tools))
				for _, tool := range tools {
					t, ok := tool.(map[string]any)
					if !ok {
						sorted = append(sorted, tool)
						continue
					}
					if arguments, ok := t["arguments"].([]any); ok {
						t = maps.Clone(t)
						t["arguments"] = slices.SortedFunc(slices.Values(arguments), byPrint)
					}
					sorted = append(sorted, t)
				}

				scope = maps.Clone(scope)
				scope["tools"] = slices.SortedFunc(slices.Values(sorted), byPrint)
				value = scope
			}
		}
		return fmt.Sprint(value), nil

	default:
		return nil, fmt.Errorf("value must be a comparable type (string, number, or boolean), not %T", value)
	}
}

// DecodeMCPServerScopes decodes the generic values of an MCPScope predicate.
// Shared with the transpiler so both read them the same way.
func DecodeMCPServerScopes(values []any) ([]*MCPServerScope, error) {

	data, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("unable to encode mcp scopes: %w", err)
	}

	out := []*MCPServerScope{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("unable to decode mcp scopes: %w", err)
	}

	return out, nil
}

// ValidateMCPServerScope validates the tools a scope names.
func ValidateMCPServerScope(scope *MCPServerScope) error {

	for i, tool := range scope.Tools {

		// A null in the tools array unmarshals to nil, which Validate skips
		// rather than rejects.
		if tool == nil {
			return makeErr(fmt.Sprintf("tools/%d", i), "requires a value on every tool")
		}
	}

	return nil
}

// ValidateMCPToolScope validates the conditions a scope puts on the arguments of
// one tool.
func ValidateMCPToolScope(tool *MCPToolScope) error {

	seen := make(map[[2]string]struct{}, len(tool.Arguments))

	for i, argument := range tool.Arguments {

		// A null in the arguments array unmarshals to nil, which Validate skips
		// rather than rejects.
		if argument == nil {
			return makeErr(fmt.Sprintf("arguments/%d", i), "requires a value on every argument")
		}

		// The same argument may carry several conditions, the way a range is two
		// of them, but not the same condition twice.
		nameop := [2]string{argument.Name, string(argument.Operator)}
		if _, ok := seen[nameop]; ok {
			return makeErr(fmt.Sprintf("arguments/%d", i), fmt.Sprintf("'%s' already has a '%s' condition", argument.Name, argument.Operator))
		}
		seen[nameop] = struct{}{}
	}

	return nil
}

// ValidateMCPToolArgumentScope validates one condition on a tool argument.
func ValidateMCPToolArgumentScope(argument *MCPToolArgumentScope) error {

	if len(argument.Values) != 1 {
		return makeErr("values", "an argument condition only supports one single value")
	}

	switch argument.Operator {

	case MCPToolArgumentScopeOperatorContains:
		value, ok := argument.Values[0].(string)
		if !ok {
			return makeErr("values/0", fmt.Sprintf("operator 'Contains' only supports a string value. Found '%T'", argument.Values[0]))
		}
		// Rego reads the empty string as a substring of everything, so the
		// condition would hold for every call.
		if value == "" {
			return makeErr("values/0", "operator 'Contains' does not support an empty value")
		}

	case MCPToolArgumentScopeOperatorEqualsOrGreaterThan, MCPToolArgumentScopeOperatorEqualsOrLesserThan:
		switch t := argument.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("operator '%s' only supports a number value. Found '%T'", argument.Operator, t))
		}

	default:
		return makeErr("operator", "an argument condition only supports operators 'Contains', 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
	}

	return nil
}

// The values of a ProxyAccess predicate: the name a client reached the apex
// with, the global apex name (Global) or one of the apex's own names, the
// hosts of its deployment's public URLs (Direct).
const (
	PredicateProxyAccessGlobal = "Global"
	PredicateProxyAccessDirect = "Direct"
)

// accessOnlyPredicateKeys are the keys describing how the request reached the
// apex, only transpiled in access policies.
var accessOnlyPredicateKeys = map[PredicateKeyValue]struct{}{
	PredicateKeyProxyRegion: {},
	PredicateKeySrcRegion:   {},
	PredicateKeyProxyAccess: {},
}

// validateRegionPredicate validates a predicate on a region: 'Equals' and
// 'NotEquals' take one region, 'Any' and 'NotAny' at least one, 'Empty' and
// 'NotEmpty' none.
func validateRegionPredicate(key PredicateKeyValue, o PredicateOperatorValue, v []any) error {

	switch o {

	case PredicateOperatorEquals, PredicateOperatorNotEquals:
		if len(v) != 1 {
			return makeErr("values", fmt.Sprintf("Key '%s' only supports one single value with operator '%s'", key, o))
		}

	case PredicateOperatorAny, PredicateOperatorNotAny:
		if len(v) == 0 {
			return makeErr("values", fmt.Sprintf("'%s' must have at least one value", key))
		}

	case PredicateOperatorEmpty, PredicateOperatorNotEmpty:
		if len(v) > 0 {
			return makeErr("values", fmt.Sprintf("Key '%s' only supports no values when operation is 'Empty' or 'NotEmpty'", key))
		}
		return nil

	default:
		return makeErr("operator", fmt.Sprintf("Key '%s' only supports operators 'Equals', 'NotEquals', 'Any', 'NotAny', 'Empty' and 'NotEmpty'", key))
	}

	seen := make(map[string]struct{}, len(v))
	for i, value := range v {
		region, ok := value.(string)
		if !ok || region == "" {
			return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' only supports non-empty string values", key))
		}
		if strings.ContainsAny(region, `"\`) {
			return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have a value that contains a quote or a backslash", key))
		}
		if _, ok := seen[region]; ok {
			return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have duplicate values", key))
		}
		seen[region] = struct{}{}
	}

	return nil
}

// ValidatePredicate validates the given Predicate.
func ValidatePredicate(p *Predicate) error {

	o := p.Operator
	v := p.Values

	switch p.Key {
	case PredicateKeyAIDomain:
		if o != PredicateOperatorAny {
			return makeErr("operator", "Key 'AIDomain' only supports operator 'Any'")
		}
		if len(v) == 0 {
			return makeErr("values", "'AIDomain' must have at least one value")
		}
		m := make(map[string]struct{}, len(v))
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'AIDomain' only supports string values")
			}
			if strings.ContainsAny(strVal, `"\`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'AIDomain' must not have a value that contains a quote or a backslash")
			}
			if strings.Contains(strVal, "://") {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Invalid domain '%s': must not be a full URL", strVal))
			}
			host, path := SplitAIDomain(strVal)
			host = strings.ToLower(host)
			// A leading *. matches any subdomain, as for provider hosts.
			domain := strings.TrimPrefix(host, "*.")
			if domain == "" || len(domain) > 253 {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'AIDomain' requires a hostname between 1 and 253 characters")
			}
			if err := ValidateDomain(fmt.Sprintf("values/%d", i), domain); err != nil {
				return err
			}
			if err := ValidateDNSName(fmt.Sprintf("values/%d", i), domain); err != nil {
				return err
			}
			if strings.ContainsAny(path, "?#*") {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Invalid path '%s': must not contain a query, fragment or wildcard", path))
			}
			strVal = host + path
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'AIDomain' must not have duplicate values")
			}
			m[strVal] = struct{}{}
			p.Values[i] = strVal
		}

	case PredicateKeyAccessControlRisk:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'AccessControlRisk' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'AccessControlRisk' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'AccessControlRisk' only supports float value. Found '%T'", t))
		}

	case PredicateKeyProxyRegion, PredicateKeySrcRegion:
		if err := validateRegionPredicate(p.Key, o, v); err != nil {
			return err
		}

	case PredicateKeyCategories:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'Categories' only supports operator 'Any' and 'NotAny'")
		}
		if len(p.Values) < 1 {
			return makeErr("values", "Key 'Categories' must have at least one value")
		}
		for i, v := range p.Values {
			if _, ok := v.(string); !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Categories' only supports string value")
			}
		}

	case PredicateKeyClientType:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'ClientType' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'ClientType' must have at least one value")
			}
			m := make(map[string]struct{}, len(v))
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'ClientType' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'ClientType' must not have a value that contains a quote")
				}
				if _, ok := m[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'ClientType' must not have duplicate values")
				}
				m[strVal] = struct{}{}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'ClientType' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyConfidentiality:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'Confidentiality' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'Confidentiality' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'Confidentiality' only supports float value. Found '%T'", t))
		}

	case PredicateKeyCustomDataTypes:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorNotEmpty && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'CustomDataTypes' only supports operators 'Any', 'NotAny', 'NotEmpty' and 'EqualsOrGreaterThan'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'CustomDataTypes' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'CustomDataTypes' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'CustomDataTypes' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'CustomDataTypes' only supports no values when operation is 'NotEmpty'")
			}
		}
		if o == PredicateOperatorEqualsOrGreaterThan {
			if len(v) != 1 {
				return makeErr("values", "Key 'CustomDataTypes' only supports one single value for 'EqualsOrGreaterThan'")
			}
			switch t := p.Values[0].(type) {
			case int, uint64, int64:
			case float64:
				p.Values[0] = int(p.Values[0].(float64))
			default:
				return makeErr("values/0", fmt.Sprintf("Key 'CustomDataTypes' only supports int value for 'EqualsOrGreaterThan'. Found '%T'", t))
			}
		}

	case PredicateKeyDstApp:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'DstApp' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'DstApp' must have at least one value")
			}
			m := make(map[string]struct{}, len(v))
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstApp' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstApp' must not have a value that contains a quote")
				}
				if _, ok := m[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstApp' must not have duplicate values")
				}
				m[strVal] = struct{}{}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'DstApp' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyDstComponent:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'DstComponent' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'DstComponent' must have at least one value")
			}
			m := make(map[string]struct{}, len(v))
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstComponent' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstComponent' must not have a value that contains a quote")
				}
				if _, ok := m[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstComponent' must not have duplicate values")
				}
				m[strVal] = struct{}{}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'DstComponent' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyDstIPRange:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'DstIPRange' only supports operator 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'DstIPRange' must have at least one value")
		}
		m := make(map[string]struct{}, len(v))
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstIPRange' only supports string values")
			}
			if _, _, err := net.ParseCIDR(strVal); err != nil {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key 'DstIPRange' only supports valid CIDR values. Found '%s'. Error while parsing: %s", strVal, err))
			}
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'DstIPRange' must not have duplicate values")
			}
			m[strVal] = struct{}{}
		}

	case PredicateKeyDataSets:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'DataSets' only supports operators 'Any', and 'NotEmpty'")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'DataSets' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DataSets' only supports string values when operator is 'Any'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DataSets' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'DataSets' only supports no values when operation is 'NotEmpty'")
			}
		}

	case PredicateKeyDLP:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'DLP' only supports operators 'Any', and 'NotEmpty'")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'DLP' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DLP' only supports string values when operator is 'Any'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'DLP' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'DLP' only supports no values when operation is 'NotEmpty'")
			}
		}

	case PredicateKeyExploits:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Exploits' only supports operators 'Any', and 'NotEmpty")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'Exploits' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Exploits' only supports string values when operator is 'Any'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Exploits' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Exploits' only supports no values when operation is 'NotEmpty'")
			}
		}

	case PredicateKeyProxyAccess:
		if o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'ProxyAccess' only supports operators 'Equals' and 'NotEquals'")
		}
		if len(v) != 1 {
			return makeErr("values", "Key 'ProxyAccess' only supports one single value")
		}
		if name, ok := v[0].(string); !ok || (name != PredicateProxyAccessGlobal && name != PredicateProxyAccessDirect) {
			return makeErr("values/0", fmt.Sprintf("Key 'ProxyAccess' only supports values '%s' and '%s'", PredicateProxyAccessGlobal, PredicateProxyAccessDirect))
		}

	case PredicateKeyTokenUsage:
		if o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", fmt.Sprintf("Key '%s' only supports operator 'EqualsOrGreaterThan'", p.Key))
		}
		if len(v) != 1 {
			return makeErr("values", fmt.Sprintf("Key '%s' only supports one single value", p.Key))
		}
		switch t := p.Values[0].(type) {
		case int, uint64, int64:
		case float64:
			// A JSON number is a float64: only a whole one fits an int64.
			if t != math.Trunc(t) || t < math.MinInt64 || t >= math.MaxInt64 {
				return makeErr("values/0", fmt.Sprintf("Key '%s' only supports a whole number. Found '%v'", p.Key, t))
			}
			p.Values[0] = int(t)
		default:
			return makeErr("values/0", fmt.Sprintf("Key '%s' only supports int value. Found '%T'", p.Key, t))
		}
		if limit, err := strconv.ParseInt(fmt.Sprint(p.Values[0]), 10, 64); err != nil || limit <= 0 {
			return makeErr("values/0", fmt.Sprintf("Key '%s' only supports a positive value. Found '%v'", p.Key, p.Values[0]))
		}

	case PredicateKeyFeatureName:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'FeatureName' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'FeatureName' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'FeatureName' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'FeatureName' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'FeatureName' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyIsIngress:
		if o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'IsIngress' only supports operator 'Equals' and 'NotEquals")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'IsIngress' only supports one single value")
		}
		if _, ok := p.Values[0].(bool); !ok {
			return makeErr("values/0", "Key 'IsIngress' only supports boolean value")
		}

	case PredicateKeyKeywords:
		if o != PredicateOperatorAny && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'Keywords' only supports operators 'Any' and 'EqualsOrGreaterThan'")
		}
		if len(v) == 0 {
			return makeErr("values", "'Keywords' must have at least one value")
		}
		if o == PredicateOperatorAny {
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Keywords' only supports string values when operator is 'Any'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Keywords' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEqualsOrGreaterThan {
			if len(v) != 1 {
				return makeErr("values", "Key 'Keywords' only supports one single value for 'EqualsOrGreaterThan'")
			}
			switch t := p.Values[0].(type) {
			case int, uint64, int64:
			case float64:
				p.Values[0] = int(p.Values[0].(float64))
			default:
				return makeErr("values/0", fmt.Sprintf("Key 'Keywords' only supports int value for 'EqualsOrGreaterThan'. Found '%T'", t))
			}
		}

	case PredicateKeyLanguages:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorNotEmpty && o != PredicateOperatorEmpty {
			return makeErr("operator", "Key 'Langues' only supports operators 'Any', 'NotAny', 'Empty', 'NotEmpty'")
		}

		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Languages' must have at least one value")
			}
		}

		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Languages' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Languages' must not have a value that contains a quote")
			}
		}

	case PredicateKeyMalcontents:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Malcontents' only supports operators 'Any', and 'NotEmpty")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'Malcontents' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Malcontents' only supports string values when operator is 'Any'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Malcontents' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Malcontents' only supports no values when operation is 'NotEmpty'")
			}
		}

	case PredicateKeyMCPAttacks:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'MCPAttacks' only supports operators 'Any' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'MCPAttacks' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'MCPAttacks' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'MCPAttacks' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'MCPAttacks' only supports no values when operation is 'NotEmpty'")
			}
		}

	case PredicateKeyMCPServer:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'MCPServer' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'MCP Servers' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'MCPServer' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'MCPServer' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'MCPServer' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyMCPScope:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'MCPScope' only supports operators 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "Key 'MCPScope' must have at least one value")
		}
		scopes, err := DecodeMCPServerScopes(v)
		if err != nil {
			return makeErr("values", "Key 'MCPScope' only supports MCP server scopes as values")
		}
		for i, scope := range scopes {
			if scope == nil {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'MCPScope' requires a value on every entry")
			}

			if o == PredicateOperatorNotAny && len(scope.Tools) > 0 {
				return makeErr(fmt.Sprintf("values/%d/tools", i), "Key 'MCPScope' can only name a server when the operator is 'NotAny'")
			}

			if err := scope.Validate(); err != nil {
				elemental.InjectAttributePath(err, fmt.Sprintf("values/%d", i))
				return err
			}
		}

	case PredicateKeyGateways:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Gateways' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Gateways' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Gateways' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Gateways' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Gateways' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyMetadata:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Metadata' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty'")
		}

		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Metadata' must have at least one value")
			}
			seenVals := make(map[string]struct{}, len(v))
			var metaKey string
			for i, val := range v {
				strVal, ok := val.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Metadata' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Metadata' must not have a value that contains a quote")
				}
				parts := strings.SplitN(strVal, "/", 2)
				if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Metadata' values must be in the form '<metadata-key>/<metadata-value>'")
				}
				if metaKey == "" {
					metaKey = parts[0]
				} else if metaKey != parts[0] {
					return makeErr(fmt.Sprintf("values/%d", i), "All Metadata values must use the same metadata key")
				}
				if _, ok := seenVals[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Metadata' must not have duplicate values")
				}
				seenVals[strVal] = struct{}{}
			}
		}

		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) != 1 {
				return makeErr("values", "Key 'Metadata' only supports exactly one bare metadata key when operation is 'Empty' or 'NotEmpty'")
			}
			strVal, ok := v[0].(string)
			if !ok {
				return makeErr("values/0", "Key 'Metadata' only supports string values")
			}
			if strings.Contains(strVal, "/") {
				return makeErr("values/0", "Key 'Metadata' must not contain '/' for Empty/NotEmpty operators")
			}
			if strVal == "" {
				return makeErr("values/0", "Key 'Metadata' must not be empty")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr("values/0", "Key 'Metadata' must not have a value that contains a quote")
			}
		}

	case PredicateKeyModality:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'Modality' only supports operator 'Any' and 'NotAny'")
		}
		if len(p.Values) < 1 {
			return makeErr("values", "Key 'Modality' must have at least one value")
		}
		for i, v := range p.Values {
			if _, ok := v.(string); !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Modality' only supports string value")
			}
		}

	case PredicateKeyModel:
		if o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'Model' only supports operator 'Equals' and 'NotEquals'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'Model' only supports one single value")
		}
		if _, ok := p.Values[0].(string); !ok {
			return makeErr("values/0", "Key 'Model' only supports string value")
		}

	case PredicateKeyPIIs:
		if o != PredicateOperatorAny && o != PredicateOperatorNotEmpty && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'PIIs' only supports operators 'Any', 'NotEmpty' and 'EqualsOrGreaterThan'")
		}
		if o == PredicateOperatorAny {
			if len(v) == 0 {
				return makeErr("values", "'PIIs' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'PIIs' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'PIIs' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'PIIs' only supports no values when operation is 'NotEmpty'")
			}
		}
		if o == PredicateOperatorEqualsOrGreaterThan {
			if len(v) != 1 {
				return makeErr("values", "Key 'PIIs' only supports one single value for 'EqualsOrGreaterThan'")
			}
			switch t := p.Values[0].(type) {
			case int, uint64, int64:
			case float64:
				p.Values[0] = int(p.Values[0].(float64))
			default:
				return makeErr("values/0", fmt.Sprintf("Key 'PIIs' only supports int value for 'EqualsOrGreaterThan'. Found '%T'", t))
			}
		}

	case PredicateKeyPlugin:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Plugin' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Plugin' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Plugin' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Plugin' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Plugin' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyProvider:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'Provider' only supports operator 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'Provider' must have at least one value")
		}
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Provider' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Provider' must not have a value that contains a quote")
			}
		}

	case PredicateKeyRelevance:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'Relevance' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'Relevance' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'Relevance' only supports float value. Found '%T'", t))
		}

	case PredicateKeyComplianceRisk:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'ComplianceRisk' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'ComplianceRisk' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'ComplianceRisk' only supports float value. Found '%T'", t))
		}

	case PredicateKeyDataPolicyRisk:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'DataPolicyRisk' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'DataPolicyRisk' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'DataPolicyRisk' only supports float value. Found '%T'", t))
		}

	case PredicateKeyRiskScore:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'RiskScore' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) == 0 || p.Values[0] == nil {
			return makeErr("values", "Risk score value is required")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'RiskScore' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, float64, uint64, int64:
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'RiskScore' only supports float value. Found '%T'", t))
		}

	case PredicateKeySecrets:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorNotEmpty && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'Secrets' only supports operators 'Any', 'NotAny', 'NotEmpty' and 'EqualsOrGreaterThan'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Secrets' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Secrets' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Secrets' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Secrets' only supports no values when operation is 'NotEmpty'")
			}
		}
		if o == PredicateOperatorEqualsOrGreaterThan {
			if len(v) != 1 {
				return makeErr("values", "Key 'Secrets' only supports one single value for 'EqualsOrGreaterThan'")
			}
			switch t := p.Values[0].(type) {
			case int, uint64, int64:
			case float64:
				p.Values[0] = int(p.Values[0].(float64))
			default:
				return makeErr("values/0", fmt.Sprintf("Key 'Secrets' only supports int value for 'EqualsOrGreaterThan'. Found '%T'", t))
			}
		}

	case PredicateKeySize:
		if o != PredicateOperatorEqualsOrLesserThan && o != PredicateOperatorEqualsOrGreaterThan {
			return makeErr("operator", "Key 'Size' only supports operators 'EqualsOrGreaterThan' and 'EqualsOrLesserThan'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'Size' only supports one single value")
		}
		switch t := p.Values[0].(type) {
		case int, uint64, int64:
		case float64:
			p.Values[0] = int(p.Values[0].(float64))
		default:
			return makeErr("values/0", fmt.Sprintf("Key 'Size' only supports int value. Found '%T'", t))
		}

	case PredicateKeySrcApp:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'SrcApp' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'SrcApp' must have at least one value")
			}
			m := make(map[string]struct{}, len(v))
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcApp' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcApp' must not have a value that contains a quote")
				}
				if _, ok := m[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcApp' must not have duplicate values")
				}
				m[strVal] = struct{}{}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'SrcApp' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeySrcComponent:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'SrcComponent' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'SrcComponent' must have at least one value")
			}
			m := make(map[string]struct{}, len(v))
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcComponent' only supports string values")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcComponent' must not have a value that contains a quote")
				}
				if _, ok := m[strVal]; ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcComponent' must not have duplicate values")
				}
				m[strVal] = struct{}{}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'SrcComponent' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeySrcIPRange:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'SrcIPRange' only supports operator 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'SrcIPRange' must have at least one value")
		}
		m := make(map[string]struct{}, len(v))
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcIPRange' only supports string values")
			}
			if _, _, err := net.ParseCIDR(strVal); err != nil {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key 'SrcIPRange' only supports valid CIDR values. Found '%s'. Error while parsing: %s", strVal, err))
			}
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'SrcIPRange' must not have duplicate values")
			}
			m[strVal] = struct{}{}
		}

	case PredicateKeyStatus:
		if o != PredicateOperatorEquals && o != PredicateOperatorNotEquals {
			return makeErr("operator", "Key 'Status' only supports operator 'Equals' and 'NotEquals'")
		}
		if len(p.Values) != 1 {
			return makeErr("values", "Key 'Status' only supports one single value")
		}
		if _, ok := p.Values[0].(string); !ok {
			return makeErr("values/0", "Key 'Status' only supports string value")
		}

	case PredicateKeyTeam:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'Team' only supports operator 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'Team' must have at least one value")
		}
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Team' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Team' must not have a value that contains a quote")
			}
		}

	case PredicateKeyTier:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'Tier' only supports operators 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'Tier' must have at least one value")
		}
		m := make(map[string]struct{}, len(v))
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Tier' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Tier' must not have a value that contains a quote")
			}
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Tier' must not have duplicate values")
			}
			m[strVal] = struct{}{}
		}

	case PredicateKeyEmailDomain:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny {
			return makeErr("operator", "Key 'EmailDomain' only supports operators 'Any' and 'NotAny'")
		}
		if len(v) == 0 {
			return makeErr("values", "'EmailDomain' must have at least one value")
		}
		m := make(map[string]struct{}, len(v))
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'EmailDomain' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'EmailDomain' must not have a value that contains a quote")
			}
			strVal = strings.ToLower(strVal)
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'EmailDomain' must not have duplicate values")
			}
			m[strVal] = struct{}{}
			p.Values[i] = strVal
		}

	case PredicateKeyTopics:
		if o != PredicateOperatorAny {
			return makeErr("operator", "Key 'Topics' only supports operator 'Any'")
		}
		if len(v) == 0 {
			return makeErr("values", "'Topics' must have at least one value")
		}
		for i, v := range v {
			strVal, ok := v.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Topics' only supports string values")
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), "Key 'Topics' must not have a value that contains a quote")
			}
		}

	case PredicateKeyToolUses:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'ToolUses' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'ToolUses' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'ToolUses' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'ToolUses' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'ToolUses' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyTools:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Tools' only supports operators 'Any' 'NotAny', 'Empty' and 'NotEmpty'")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Tools' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Tools' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Tools' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Tools' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}

	case PredicateKeyWorkspace:
		if o != PredicateOperatorAny && o != PredicateOperatorNotAny && o != PredicateOperatorEmpty && o != PredicateOperatorNotEmpty {
			return makeErr("operator", "Key 'Workspace' only supports operators 'Any', 'NotAny', 'Empty' and 'NotEmpty")
		}
		if o == PredicateOperatorAny || o == PredicateOperatorNotAny {
			if len(v) == 0 {
				return makeErr("values", "'Workspace' must have at least one value")
			}
			for i, v := range v {
				strVal, ok := v.(string)
				if !ok {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Workspace' only supports string values when operator is 'Any' or 'NotAny'")
				}
				if strings.Contains(strVal, `"`) {
					return makeErr(fmt.Sprintf("values/%d", i), "Key 'Workspace' must not have a value that contains a quote")
				}
			}
		}
		if o == PredicateOperatorEmpty || o == PredicateOperatorNotEmpty {
			if len(v) > 0 {
				return makeErr("values", "Key 'Workspace' only supports no values when operation is 'Empty' or 'NotEmpty'")
			}
		}
	}

	return nil
}

// policySimulationPrincipalFields lists the fields each principal type uses, the required one first.
var policySimulationPrincipalFields = map[PolicySimulationPrincipalTypeValue][]string{
	PolicySimulationPrincipalTypeUser: {"claims"},
	PolicySimulationPrincipalTypeTeam: {"teams"},
	PolicySimulationPrincipalTypeApp:  {"sourceAppComponent", "userClaims"},
}

// ValidatePolicySimulation validates the policy simulation object.
func ValidatePolicySimulation(simulation *PolicySimulation) error {

	if simulation.TransportMode == PolicySimulationTransportModeGateway && simulation.GatewayName == "" {
		return makeErr("gatewayName", "'gatewayName' is required when 'transportMode' is 'Gateway'.")
	}

	if (simulation.Provider == "") == (simulation.DestinationAppComponent == "") {
		return makeErr("provider", "Exactly one of 'provider' and 'destinationAppComponent' must be set.")
	}

	if simulation.DestinationAppComponent != "" {
		if err := ValidateAppComponentReferences("destinationAppComponent", []string{simulation.DestinationAppComponent}); err != nil {
			return err
		}
	}

	fields, ok := policySimulationPrincipalFields[simulation.PrincipalType]
	if !ok {
		return makeErr("principalType", fmt.Sprintf("Unknown principal type '%s'.", simulation.PrincipalType))
	}

	supplied := map[string]bool{
		"claims":             len(simulation.Claims) > 0,
		"teams":              len(simulation.Teams) > 0,
		"sourceAppComponent": simulation.SourceAppComponent != "",
		"userClaims":         len(simulation.UserClaims) > 0,
	}

	if !supplied[fields[0]] {
		return makeErr(fields[0], fmt.Sprintf("'%s' is required when 'principalType' is '%s'.", fields[0], simulation.PrincipalType))
	}

	for _, name := range []string{"claims", "teams", "sourceAppComponent", "userClaims"} {
		if supplied[name] && !slices.Contains(fields, name) {
			return makeErr(name, fmt.Sprintf("'%s' cannot be set when 'principalType' is '%s'.", name, simulation.PrincipalType))
		}
	}

	if simulation.PrincipalType == PolicySimulationPrincipalTypeApp {
		return ValidateAppComponentReferences("sourceAppComponent", []string{simulation.SourceAppComponent})
	}

	return nil
}

// ValidatePrincipal validates the principal object.
func ValidatePrincipal(principal *Principal) error {

	switch principal.Type {
	case PrincipalTypeApp:
		if principal.App == nil {
			return makeErr("app", "'App' must have its information defined.")
		}
		if principal.User != nil || principal.External != nil {
			return makeErr("app", "'App' must not have 'User' or 'External' defined.")
		}
	case PrincipalTypeUser:
		if principal.User == nil {
			return makeErr("user", "'User' must have its information defined.")
		}
		if principal.App != nil || principal.External != nil {
			return makeErr("user", "'User' must not have 'App' or 'External' defined.")
		}
	case PrincipalTypeExternal:
		if principal.External == nil {
			return makeErr("external", "'External' must have its information defined.")
		}
		if principal.User != nil || principal.App != nil {
			return makeErr("external", "'External' must not have 'User' or 'App' defined.")
		}
	}

	if app := principal.App; app != nil {
		if err := validateWorkloadHash(app.WorkloadGroupLabel, app.WorkloadGroupHash, "principal.app.workloadGroupHash", false); err != nil {
			return err
		}
		if err := validateWorkloadHash(app.WorkloadGroupSetLabel, app.WorkloadGroupSetHash, "principal.app.workloadGroupSetHash", true); err != nil {
			return err
		}
	}

	return nil
}

// ValidateAlertDefinition validates the entire alert definition object.
func ValidateAlertDefinition(alertDefinition *AlertDefinition) error {

	matches := map[string]any{}
	for _, name := range alertDefinition.Sinks {
		if _, ok := matches[name]; !ok {
			matches[name] = nil
			continue
		}
		return makeErr("sinks", fmt.Sprintf("you cannot have duplicate sinks applied ('%s')", name))
	}

	if alertDefinition.Trigger != nil {
		if alertDefinition.Trigger.Occurrences > 25 {
			return makeErr("trigger", fmt.Sprintf("you cannot set occurrences ('%d') higher than 25. Please consider setting a cooldown in combination.", alertDefinition.Trigger.Occurrences))
		}
	}

	return nil
}

// ValidateSink validates the sink object.
func ValidateSink(sink *Sink) error {

	switch sink.Type {
	case SinkTypeDatabahn:
		if sink.Databahn == nil {
			return makeErr("databahn", "'Databahn' must have its configuration defined.")
		}
		if sink.Email != nil || sink.PagerDuty != nil || sink.Slack != nil || sink.Splunk != nil || sink.MsTeams != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'Databahn', only the databahn property must be set.")
		}
	case SinkTypeEmail:
		if sink.Email == nil {
			return makeErr("email", "'Email' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.PagerDuty != nil || sink.Slack != nil || sink.Splunk != nil || sink.MsTeams != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'Email', only the email property must be set.")
		}
	case SinkTypePagerDuty:
		if sink.PagerDuty == nil {
			return makeErr("pagerDuty", "'PagerDuty' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.Email != nil || sink.Slack != nil || sink.Splunk != nil || sink.MsTeams != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'PageDuty', only the pagerDuty property must be set.")
		}
	case SinkTypeSlack:
		if sink.Slack == nil {
			return makeErr("slack", "'Slack' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.Email != nil || sink.PagerDuty != nil || sink.Splunk != nil || sink.MsTeams != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'Slack', only the slack property must be set.")
		}
	case SinkTypeSplunk:
		if sink.Splunk == nil {
			return makeErr("splunk", "'Splunk' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.Email != nil || sink.PagerDuty != nil || sink.Slack != nil || sink.MsTeams != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'Splunk', only the splunk property must be set.")
		}
	case SinkTypeMSTeams:
		if sink.MsTeams == nil {
			return makeErr("msTeams", "'MSTeams' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.Email != nil || sink.PagerDuty != nil || sink.Slack != nil || sink.Splunk != nil || sink.Webhook != nil {
			return makeErr("type", "If type is 'MSTeams', only the msTeams property must be set.")
		}
	case SinkTypeWebhook:
		if sink.Webhook == nil {
			return makeErr("webhook", "'Webhook' must have its configuration defined.")
		}
		if sink.Databahn != nil || sink.Email != nil || sink.PagerDuty != nil || sink.Slack != nil || sink.Splunk != nil || sink.MsTeams != nil {
			return makeErr("type", "If type is 'Webhook', only the webhook property must be set.")
		}
	}

	return nil
}

const sinkWebhookMaxHeaders = 20

// sinkWebhookReservedHeaders are managed by the HTTP client or describe the
// framing of the request, so a webhook cannot set them.
var sinkWebhookReservedHeaders = []string{"host", "content-length", "transfer-encoding", "connection"}

// ValidateSinkWebhook validates the URL and the headers of a webhook sink. The
// URL and the header values are secrets that can be left empty to keep the
// stored ones, so their presence is checked by the processors. The generated
// validation skips secret attributes, so the URL format is checked here.
func ValidateSinkWebhook(webhook *SinkWebhook) error {

	if err := ValidateURL("webhookURL", webhook.WebhookURL); err != nil {
		return err
	}
	if u, _ := url.Parse(webhook.WebhookURL); u != nil && u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return makeErr("webhookURL", "The URL must use the http or https scheme.")
	}

	if len(webhook.Headers) > sinkWebhookMaxHeaders {
		return makeErr("headers", fmt.Sprintf("There can be at most %d headers.", sinkWebhookMaxHeaders))
	}

	names := make(map[string]struct{}, len(webhook.Headers))
	for _, header := range webhook.Headers {
		if header == nil {
			return makeErr("headers", "A header must not be null.")
		}

		name := strings.ToLower(header.Name)
		if slices.Contains(sinkWebhookReservedHeaders, name) {
			return makeErr("headers", fmt.Sprintf("The header '%s' cannot be set.", header.Name))
		}
		if _, ok := names[name]; ok {
			return makeErr("headers", fmt.Sprintf("The header '%s' is set more than once.", header.Name))
		}
		names[name] = struct{}{}

		if strings.ContainsAny(header.Value, "\r\n") {
			return makeErr("headers", fmt.Sprintf("The value of the header '%s' must not contain a line break.", header.Name))
		}
	}

	return nil
}

// ValidateSinkCheck validates a sink check request.
func ValidateSinkCheck(check *SinkCheck) error {

	switch {
	case check.SinkID == "" && check.Webhook == nil:
		return makeErr("sinkID", "Give 'sinkID' or an unsaved webhook ('webhook')")
	case check.SinkID == "" && check.Webhook.WebhookURL == "":
		return makeErr("webhook", "An unsaved webhook needs its 'webhookURL'")
	}

	return nil
}

// ValidateTrafficControl validates the traffic control object.
func ValidateTrafficControl(tc *TrafficControl) error {

	if tc == nil {
		return nil
	}

	allowed := make(map[string]struct{}, len(tc.AllowedHostSets))
	for _, name := range tc.AllowedHostSets {
		allowed[name] = struct{}{}
	}

	for i, name := range tc.BlockedHostSets {
		if _, ok := allowed[name]; ok {
			return makeErr(fmt.Sprintf("blockedHostSets/%d", i), fmt.Sprintf("Host set '%s' cannot appear in both allowedHostSets and blockedHostSets", name))
		}
	}

	return nil
}

// ValidateApp validates the app object
func ValidateApp(app *App) error {

	m := make(map[string]struct{}, len(app.Components))
	wgm := make(map[string]struct{}, len(app.Components))
	for i, component := range app.Components {
		if component.Name == "_default" {
			return makeErr("name", "_default is a reserved component name")
		}

		// ensure component selector type matches the app selector type
		switch app.Selector.Type {
		case AppSelectorTypeKubernetes:
			if component.Selector.Type != AppComponentSelectorTypeKubernetes {
				return makeErr(fmt.Sprintf("components/%d/selector", i), fmt.Sprintf("component '%s' selector type must be 'Kubernetes' to match the app selector type", component.Name))
			}
		case AppSelectorTypeNone:
			if component.Selector.Type != AppComponentSelectorTypeNone {
				return makeErr(fmt.Sprintf("components/%d/selector", i), fmt.Sprintf("component '%s' selector type must be 'None' to match the app selector type", component.Name))
			}
		}

		// ensure component names are unique
		if _, ok := m[component.Name]; ok {
			return makeErr("name", fmt.Sprintf("another component is already named '%s'", component.Name))
		}
		m[component.Name] = struct{}{}

		// ensure component selectors are unique
		wgh := WorkloadGroupHashFromSelector(&component.Selector, app.Name, component.Name)
		if wgh == "" {
			return makeErr(fmt.Sprintf("components/%d/selector", i), fmt.Sprintf("component '%s' has an invalid selector (workload group hash computation failed)", component.Name))
		}
		if _, ok := wgm[wgh]; ok {
			return makeErr(fmt.Sprintf("components/%d/selector", i), fmt.Sprintf("another component is already using the same selector as component '%s'", component.Name))
		}
		wgm[wgh] = struct{}{}

		// ensure Kubernetes component selectors all carry the same namespace
		if component.Selector.Type == AppComponentSelectorTypeKubernetes {
			if app.Selector.Kubernetes.KubernetesNamespace != component.Selector.Kubernetes.KubernetesNamespace {
				return makeErr(fmt.Sprintf("components/%d/selector", i), "Kubernetes component selectors must carry the same Kubernetes namespace as the Kubernetes app selector")
			}
		}

		// traffic control is only supported for Kubernetes components
		tc := component.TrafficControl
		if tc != nil && component.Selector.Type != AppComponentSelectorTypeKubernetes {
			return makeErr(fmt.Sprintf("components/%d/trafficControl", i), fmt.Sprintf("component '%s' can only have traffic control configured when its selector type is 'Kubernetes'", component.Name))
		}

		// validate traffic control cross-field constraints
		if tc != nil {
			if err := ValidateTrafficControl(tc); err != nil {
				elemental.InjectAttributePath(err, fmt.Sprintf("components/%d/trafficControl", i))
				return err
			}
		}
	}

	otelReceivers := map[string]struct{}{}
	for _, otelReceiver := range app.OtelReceivers {
		endpoint := otelReceiver.Endpoint

		// we should be able to split the IP:Port pair
		// NOTE: this is already being done in ValidateIPPort, but we cannot rely on this in this function
		host, portStr, err := net.SplitHostPort(endpoint)
		if err != nil {
			return makeErr("otelReceivers", fmt.Sprintf("Invalid IP:Port pair '%s': %s", endpoint, err))
		}
		if host == "" {
			host = "0.0.0.0"
		}
		if portStr == "" {
			return makeErr("otelReceivers", fmt.Sprintf("Invalid IP:Port pair '%s': port is empty", endpoint))
		}
		endpoint = net.JoinHostPort(host, portStr)

		if _, ok := otelReceivers[endpoint]; ok {
			return makeErr("otelReceivers", fmt.Sprintf("duplicate OpenTelemetry receiver endpoint '%s'", otelReceiver.Endpoint))
		}
		otelReceivers[endpoint] = struct{}{}
	}

	return nil
}

// ValidatePEM validates a string contains a PEM.
func ValidatePEM(attribute string, pemdata string) error {

	if pemdata == "" {
		return nil
	}

	var i int
	var block *pem.Block
	rest := []byte(pemdata)

	for {
		block, rest = pem.Decode(rest)

		if block == nil {
			return makeErr(attribute, fmt.Sprintf("Unable to decode PEM number %d", i))
		}

		if len(rest) == 0 {
			return nil
		}
		i++
	}
}

// ValidateCert validates the given PEM bytes contain a valid X.509 certificate.
func ValidateCert(attribute string, pemdata string) error {
	return a3sapi.ValidateCert(attribute, pemdata)
}

// ValidateHostname validates the given value is a bare hostname.
func ValidateHostname(attribute string, h string) error {
	return a3sapi.ValidateHostname(attribute, h)
}

// ValidateMTLSSource validates the given MTLSSource.
func ValidateMTLSSource(source *MTLSSource) error {
	var ciscoDuo *a3sapi.MTLSSourceCiscoDuo
	if source.CiscoDuoApplicationCredentials != nil {
		ciscoDuo = &a3sapi.MTLSSourceCiscoDuo{}
	}

	var entra *a3sapi.MTLSSourceEntra
	if source.EntraApplicationCredentials != nil {
		entra = &a3sapi.MTLSSourceEntra{}
	}

	var googleWorkspace *a3sapi.MTLSSourceGoogle
	if source.GoogleWorkspaceApplicationCredentials != nil {
		googleWorkspace = &a3sapi.MTLSSourceGoogle{}
	}

	var okta *a3sapi.MTLSSourceOkta
	if source.OktaApplicationCredentials != nil {
		okta = &a3sapi.MTLSSourceOkta{}
	}

	return a3sapi.ValidateMTLSSource(&a3sapi.MTLSSource{
		ClaimsRetrievalMode:                   a3sapi.MTLSSourceClaimsRetrievalModeValue(source.ClaimsRetrievalMode),
		CiscoDuoApplicationCredentials:        ciscoDuo,
		EntraApplicationCredentials:           entra,
		GoogleWorkspaceApplicationCredentials: googleWorkspace,
		OktaApplicationCredentials:            okta,
	})
}

// ValidateSAMLSource validates the given SAMLSource.
func ValidateSAMLSource(source *SAMLSource) error {
	return a3sapi.ValidateSAMLSource(&a3sapi.SAMLSource{
		IDPCertificate: source.IDPCertificate,
		IDPIssuer:      source.IDPIssuer,
		IDPMetadata:    source.IDPMetadata,
		IDPMetadataURL: source.IDPMetadataURL,
		IDPURL:         source.IDPURL,
	})
}

// ValidateKeys validates the given included keys.
func ValidateKeys(attribute string, keys []string) error {
	return a3sapi.ValidateKeys(attribute, keys)
}

// ValidateAgent validates the agent object.
func ValidateAgent(agent *Agent) error {

	if agent.Principal.Type != PrincipalTypeUser {
		return makeErr("principal", "'Principal' must be of type User")
	}

	return nil
}

// ValidateAgentConfig validates the agent configuration object.
func ValidateAgentConfig(agentConfig *AgentConfig) error {

	// Duration validation is already done prior to this
	if d, _ := time.ParseDuration(agentConfig.ConfigRefreshInterval); d < 5*time.Minute {
		return makeErr("configRefreshInterval", "'ConfigRefreshInterval' cannot be lower than 5m")
	}

	if d, _ := time.ParseDuration(agentConfig.DiagnosticUploadDeadline); d < time.Hour {
		return makeErr("diagnosticUploadDeadline", "'DiagnosticUploadDeadline' cannot be lower than 1h")
	}

	if d, _ := time.ParseDuration(agentConfig.DomainReportInterval); d < 5*time.Minute {
		return makeErr("domainReportInterval", "'DomainReportInterval' cannot be lower than 5m")
	}

	if d, _ := time.ParseDuration(agentConfig.PingInterval); d < 5*time.Minute {
		return makeErr("pingInterval", "'PingInterval' cannot be lower than 5m")
	}

	if d, _ := time.ParseDuration(agentConfig.ScanInterval); d < 30*time.Second {
		return makeErr("scanInterval", "'ScanInterval' cannot be lower than 30s")
	}

	if d, _ := time.ParseDuration(agentConfig.ScanReportInterval); d < 5*time.Minute {
		return makeErr("scanReportInterval", "'ScanReportInterval' cannot be lower than 5m")
	}

	if d, _ := time.ParseDuration(agentConfig.TokenTTLFetchInterval); d < 10*time.Minute {
		return makeErr("tokenTTLFetchInterval", "'TokenTTLFetchInterval' cannot be lower than 10m")
	}

	if d, _ := time.ParseDuration(agentConfig.TokenValidity); d < 30*time.Second || d > 720*time.Hour {
		return makeErr("tokenValidity", "'TokenValidity' cannot be lower than 30s or greater than 720h")
	}

	if agentConfig.NotifyCooldown != "" {
		if d, _ := time.ParseDuration(agentConfig.NotifyCooldown); d < 5*time.Second {
			return makeErr("notifyCooldown", "'NotifyCooldown' cannot be lower than 5s")
		}
	}

	if agentConfig.ProcessPollInterval != "" {
		if d, _ := time.ParseDuration(agentConfig.ProcessPollInterval); d < time.Minute {
			return makeErr("processPollInterval", "'ProcessPollInterval' cannot be lower than 1m")
		}
	}

	// Port
	if agentConfig.ListeningPort != "" {
		port, err := strconv.Atoi(agentConfig.ListeningPort)

		if err != nil {
			return makeErr("listeningPort", "Invalid 'ListeningPort'. It should be in the range 1024-49151.")
		}

		if port < 1024 || port > 49151 {
			return makeErr("listeningPort", "'ListeningPort' should be in the range 1024-49151.")
		}
	}

	switch agentConfig.ReleaseTrain {
	case AgentConfigReleaseTrainStableMinusN:
		if agentConfig.ReleaseTrainOffset < 1 || agentConfig.ReleaseTrainOffset > 5 {
			return makeErr("releaseTrainOffset", "'ReleaseTrainOffset' should be in the range 1-5.")
		}
	case AgentConfigReleaseTrainSpecificVersion:
		if agentConfig.ReleaseTrainVersion == "" {
			return makeErr("releaseTrainVersion", "'releaseTrainVersion' must not be empty if specific version is selected")
		}

		if _, err := semver.NewVersion(agentConfig.ReleaseTrainVersion); err != nil {
			return makeErr("releaseTrainVersion", "'releaseTrainVersion' must be a valid semantic version")
		}
	}

	for i, portRange := range agentConfig.DriverPortRanges {
		if portRange.Start <= 0 || portRange.Start >= 65535 {
			return makeErr("driverPortRanges", fmt.Sprintf("Invalid start port '%d' (position %d): must be within range of 0 and 65535", portRange.Start, i))
		}

		if portRange.End <= 0 || portRange.End >= 65535 {
			return makeErr("driverPortRanges", fmt.Sprintf("Invalid end port '%d' (position %d): must be within range of 0 and 65535", portRange.End, i))
		}

		if portRange.Start > portRange.End {
			return makeErr("driverPortRanges", fmt.Sprintf("port start '%d' (position %d) must be less than or equal to port end '%d'", portRange.Start, i, portRange.End))
		}
	}

	matches := make(map[string]struct{}, len(agentConfig.EndpointPolicies))
	for i, aepol := range agentConfig.EndpointPolicies {
		if _, ok := matches[aepol]; !ok {
			matches[aepol] = struct{}{}
			continue
		}
		return makeErr(fmt.Sprintf("endpointPolicies/%d", i), fmt.Sprintf("you cannot have duplicate endpoint policies applied ('%s')", aepol))
	}

	return nil
}

// ValidateLogBundle validates the log bundle object.
func ValidateLogBundle(logbundle *LogBundle) error {

	if logbundle.Principal.Type != PrincipalTypeUser {
		return makeErr("principal", "'Principal' must be of type User")
	}

	return nil
}

// ValidateEndpointPolicy validates the given endpoint policy.
func ValidateEndpointPolicy(p *EndpointPolicy) error {

	if p.Message != "" {
		if strings.Contains(p.Message, `"`) || strings.Contains(p.Message, `\`) {
			return makeErr("message", "'Message' must not contain a quote or backslash")
		}
	}

	return nil
}

// ValidateEndpointPolicyPredicate validates the given endpoint predicate.
func ValidateEndpointPolicyPredicate(p *EndpointPolicyPredicate) error {

	o := p.Operator
	v := p.Values

	switch p.Key {
	case EndpointPolicyPredicateKeyAIDomain:
		if o != EndpointPolicyPredicateOperatorAny && o != EndpointPolicyPredicateOperatorNotAny &&
			o != EndpointPolicyPredicateOperatorEquals && o != EndpointPolicyPredicateOperatorNotEquals &&
			o != EndpointPolicyPredicateOperatorContains {
			return makeErr("operator", fmt.Sprintf("Key '%s' only supports operator 'Any', 'NotAny', 'Equals', 'NotEquals' and 'Contains'", p.Key))
		}
		if len(v) < 1 {
			return makeErr("values", fmt.Sprintf("Key '%s' must have at least one value", p.Key))
		}
		if len(v) > 1 && (o == EndpointPolicyPredicateOperatorEquals || o == EndpointPolicyPredicateOperatorNotEquals) {
			return makeErr("values", fmt.Sprintf("Key '%s' must have only one value", p.Key))
		}
		m := make(map[string]struct{}, len(v))
		for i, vv := range v {
			strVal, ok := vv.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' only supports string value", p.Key))
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have a value that contains a quote", p.Key))
			}
			if err := ValidateDomain(fmt.Sprintf("values/%d", i), strVal); err != nil {
				return err
			}
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have duplicate values", p.Key))
			}
			m[strVal] = struct{}{}
		}

	case EndpointPolicyPredicateKeyCommandLine, EndpointPolicyPredicateKeyProcessName:
		if o != EndpointPolicyPredicateOperatorAny && o != EndpointPolicyPredicateOperatorNotAny &&
			o != EndpointPolicyPredicateOperatorEquals && o != EndpointPolicyPredicateOperatorNotEquals &&
			o != EndpointPolicyPredicateOperatorContains {
			return makeErr("operator", fmt.Sprintf("Key '%s' only supports operator 'Any', 'NotAny', 'Equals', 'NotEquals' and 'Contains'", p.Key))
		}
		if len(v) < 1 {
			return makeErr("values", fmt.Sprintf("Key '%s' must have at least one value", p.Key))
		}
		if len(v) > 1 && (o == EndpointPolicyPredicateOperatorEquals || o == EndpointPolicyPredicateOperatorNotEquals) {
			return makeErr("values", fmt.Sprintf("Key '%s' must have only one value", p.Key))
		}
		m := make(map[string]struct{}, len(v))
		for i, vv := range v {
			strVal, ok := vv.(string)
			if !ok {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' only supports string value", p.Key))
			}
			if strings.Contains(strVal, `"`) {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have a value that contains a quote", p.Key))
			}
			if _, ok := m[strVal]; ok {
				return makeErr(fmt.Sprintf("values/%d", i), fmt.Sprintf("Key '%s' must not have duplicate values", p.Key))
			}
			m[strVal] = struct{}{}
		}
	}

	return nil
}

// ValidateRegexp validates the given input is a valid re2 regex.
func ValidateRegexp(attribute string, r string) error {

	if r == "" {
		return nil
	}

	if _, err := regexp.Compile(r); err != nil {
		return makeErr(attribute, fmt.Sprintf("Invalid regexp: %s", err))
	}

	return nil
}

// ValidateRegexps validates the regular expressions of a custom data type
// as the pipelines run them: RE2, with one capturing group at most.
func ValidateRegexps(attribute string, r []string) error {

	for i, rr := range r {

		re, err := regexp.Compile(rr)
		if err != nil {
			return makeErr(attribute, fmt.Sprintf("Regular expression %d is not valid: %s", i+1, explainRegexpError(err)))
		}

		if n := re.NumSubexp(); n > 1 {
			return makeErr(attribute, fmt.Sprintf("Regular expression %d has %d capturing groups, at most 1 is allowed: make the others non-capturing with (?:...)", i+1, n))
		}
	}

	return nil
}

// explainRegexpError says what RE2 refused, naming the Perl features it
// does not have.
func explainRegexpError(err error) string {

	var serr *syntax.Error
	if !errors.As(err, &serr) {
		return err.Error()
	}

	switch {
	case serr.Code == syntax.ErrInvalidEscape && len(serr.Expr) == 2 && serr.Expr[1] >= '1' && serr.Expr[1] <= '9':
		return fmt.Sprintf("backreferences like %s are not supported", serr.Expr)
	case serr.Code == syntax.ErrInvalidPerlOp && (strings.HasPrefix(serr.Expr, "(?=") || strings.HasPrefix(serr.Expr, "(?!") || strings.HasPrefix(serr.Expr, "(?<")):
		return "lookarounds like (?=...) and (?<=...) are not supported"
	default:
		return fmt.Sprintf("%s: `%s`", serr.Code, serr.Expr)
	}
}

// Limits on the texts of a corpus, tighter than the analysis pipelines' own so
// a custom data type stays a few MB at worst.
const (
	corpusAnchorsMax         = 500
	corpusProbesMax          = 200
	trafficSampleMessagesMax = 2000
	corpusTextMaxChars       = 1000

	// trafficSampleCharsMax bounds what an evaluation embeds before the
	// pipelines cache it: about 15s on a laptop, under their 30s timeout.
	trafficSampleCharsMax = 300_000
)

// ValidateCorpusAnchors validates the anchors of a corpus.
func ValidateCorpusAnchors(attribute string, anchors []string) error {
	return validateCorpusTexts(attribute, anchors, corpusAnchorsMax)
}

// ValidateCorpusProbes validates a list of messages a corpus is evaluated against.
func ValidateCorpusProbes(attribute string, probes []string) error {
	return validateCorpusTexts(attribute, probes, corpusProbesMax)
}

// ValidateTrafficSampleMessages validates the messages of a traffic sample.
func ValidateTrafficSampleMessages(attribute string, messages []string) error {

	if err := validateCorpusTexts(attribute, messages, trafficSampleMessagesMax); err != nil {
		return err
	}

	var total int
	for _, m := range messages {
		total += utf8.RuneCountInString(m)
	}
	if total > trafficSampleCharsMax {
		return makeErr(attribute, fmt.Sprintf("Too much text: %d characters, at most %d lines or %d characters, whichever comes first", total, trafficSampleMessagesMax, trafficSampleCharsMax))
	}

	return nil
}

func validateCorpusTexts(attribute string, texts []string, maxItems int) error {

	if len(texts) > maxItems {
		return makeErr(attribute, fmt.Sprintf("Too many entries: %d, at most %d", len(texts), maxItems))
	}

	for i, t := range texts {
		if strings.TrimSpace(t) == "" {
			return makeErr(attribute, fmt.Sprintf("Entry %d is empty", i))
		}
		if n := utf8.RuneCountInString(t); n > corpusTextMaxChars {
			return makeErr(attribute, fmt.Sprintf("Entry %d is too long: %d characters, at most %d", i, n, corpusTextMaxChars))
		}
	}

	return nil
}

// ValidateIP validates the given input is a valid IP address.
func ValidateIP(attribute string, ipStr string) error {

	if ipStr == "" {
		return nil
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return makeErr(attribute, fmt.Sprintf("Invalid IP address '%s'", ipStr))
	}

	return nil
}

// ValidateIPsOrRanges validates the given input as an IP address or CIDR range.
func ValidateIPsOrRanges(attribute string, ipStrs []string) error {

	for i, ipStr := range ipStrs {
		if ipStr == "" {
			return makeErr(attribute, fmt.Sprintf("IP at index %d is empty", i))
		}

		if err := ValidateIPOrRange(attribute, ipStr); err != nil {
			return err
		}
	}

	return nil
}

// ValidateIPOrRange validates the given input as an IP address or CIDR range.
func ValidateIPOrRange(attribute string, ipStr string) error {

	if ipStr == "" {
		return nil
	}

	if _, err := netip.ParseAddr(ipStr); err == nil {
		return nil
	}

	if _, err := netip.ParsePrefix(ipStr); err == nil {
		return nil
	}

	return makeErr(attribute, fmt.Sprintf("Invalid IP address or range '%s'", ipStr))
}

// ValidateIPPort validate the given input is a valid IP:Port pair.
// The port must be in the range 0-65535 and the host must be a valid IP address.
// If the IP is empty, the any address (0.0.0.0) will be assumed.
// The IP must be an IP address, hostnames are not allowed.
func ValidateIPPort(attribute string, ipPort string) error {
	// we should be able to split the IP:Port pair
	host, portStr, err := net.SplitHostPort(ipPort)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("Invalid IP:Port pair '%s': %s", ipPort, err))
	}

	if host == "" {
		host = "0.0.0.0"
	}

	if portStr == "" {
		return makeErr(attribute, fmt.Sprintf("Invalid IP:Port pair '%s': port is empty", ipPort))
	}

	// ensure the port is indeed a number and is within range
	if err = ValidatePort(attribute, portStr); err != nil {
		return err
	}

	// ensure the host is indeed an IP address: hostnames are not allowed
	ip := net.ParseIP(host)
	if ip == nil {
		return makeErr(attribute, fmt.Sprintf("Invalid IP address '%s': %s", host, err))
	}

	return nil
}

// ValidatePort checks that the port is a valid number in the range 0-65535.
func ValidatePort(attribute string, portStr string) error {

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("Invalid port '%s': %s", portStr, err))
	}

	if port <= 0 || port >= 65535 {
		return makeErr(attribute, fmt.Sprintf("Invalid port '%d': must be within range of 0 and 65535", port))
	}

	return nil
}

// ValidatePorts checks that every port in the given list is a valid port number
// in the range 1-65535.
func ValidatePorts(attribute string, ports []int) error {

	for i, port := range ports {
		if port < 1 || port > 65535 {
			return makeErr(attribute, fmt.Sprintf("Invalid port '%d' at index %d: must be within range of 1 and 65535", port, i))
		}
	}

	return nil
}

// SplitAIDomain splits an AIDomain predicate value into its host and its path,
// without trailing slash. The path is empty when the value is a bare host.
func SplitAIDomain(value string) (host string, path string) {

	host, path, found := strings.Cut(value, "/")
	if !found {
		return host, ""
	}

	return host, strings.TrimRight("/"+path, "/")
}

// ValidateDomain checks that string sent is actually a domain.
func ValidateDomain(attribute string, domain string) error {

	if domain == "" {
		return nil
	}

	if u, err := url.Parse(domain); err == nil && u.Scheme != "" {
		return makeErr(attribute, fmt.Sprintf("Invalid domain '%s': must not be a full URL", domain))
	}

	// @TODO: Uncomment
	// some clients are still sending IPs.
	// Since we can't rely on good citizenship, this will refuse plain
	// and simple if the domain is an IP address. However to not break
	// existing clients (the whole batch of visited URL would be refused)
	// right now there is a check in the processor to force ignore IP

	// if net.ParseIP(domain) != nil {
	// 	return makeErr(attribute, fmt.Sprintf("Invalid domain '%s': must not be an IP address", domain))
	// }

	if strings.ContainsAny(domain, "/?#") {
		return makeErr(attribute, fmt.Sprintf("Invalid domain '%s': must not contain slashes, query, or fragment", domain))
	}

	if strings.HasPrefix(domain, "www.") {
		return makeErr(attribute, fmt.Sprintf("Invalid domain '%s': must not have 'www.' prefix", domain))
	}

	// TODO: remove the localhost check when we stop reporting this
	// from acushield and webext.
	if !strings.Contains(domain, ".") && domain != "localhost" {
		return makeErr(attribute, fmt.Sprintf("Invalid domain '%s': must contain at least one dot", domain))
	}

	return nil
}

// ValidateAgentConfig validates the agent configuration object.
func ValidateOrgStorage(orgStorage *OrgStorage) error {

	byteCount := len(orgStorage.Value)
	sizeKB := float64(byteCount) / 1e3

	if sizeKB > 200 {
		return makeErr("value", "The value is limited to 200KB")
	}

	return nil
}

// ValidateIngestTrace validates an ingest trace object.
func ValidateIngestTrace(ingestTrace *IngestTrace) error {

	if len(ingestTrace.Traces) == 0 && ingestTrace.Raw == "" {
		return makeErr("spans", "You must provide either at least one trace or a raw ingestion value")
	}

	if len(ingestTrace.Traces) > 0 && ingestTrace.Raw != "" {
		return makeErr("spans", "You cannot provide both traces and a raw ingestion value")
	}

	return nil
}

// ValidateOTLPJSON validates the given input is a valid OTLP JSON string.
func ValidateOTLPJSON(attribute, otlpJSON string) error {

	if otlpJSON == "" {
		return nil
	}

	if _, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(otlpJSON)); err != nil {
		return makeErr(attribute, fmt.Sprintf("'%s' is invalid OTLP JSON: %s", attribute, err))
	}

	return nil
}

// ValidateSpanID validates the span ID. It must be a hex encoded string and must be 8 bytes long.
func ValidateSpanID(attribute, spanID string) error {

	if spanID == "" {
		return nil
	}

	b, err := hex.DecodeString(spanID)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("'%s' must be a valid hex string: %s", attribute, err))
	}
	if len(b) != 8 {
		return makeErr(attribute, fmt.Sprintf("'%s' must be exactly 8 bytes long.", attribute))
	}

	return nil
}

// ValidateTraceID validates the trace ID. It must be a hex encoded string and must be 16 bytes long.
func ValidateTraceID(attribute, traceID string) error {

	if traceID == "" {
		return nil
	}

	b, err := hex.DecodeString(traceID)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("'%s' must be a valid hex string: %s", attribute, err))
	}
	if len(b) != 16 {
		return makeErr(attribute, fmt.Sprintf("'%s' must be exactly 16 bytes long.", attribute))
	}

	return nil
}

// ValidateCron validates the expressions is a valid crontab string.
func ValidateCron(attribute string, expr string) error {

	if expr == "" {
		return nil
	}

	if _, err := cron.ParseStandard(expr); err != nil {
		return makeErr(attribute, fmt.Sprintf("'%s' is not a valid crontab expression: %s", expr, err))
	}

	return nil
}

// ValidateAIPlugin validates the AIPlugin object.
func ValidateAIPlugin(plugin *AIPlugin) error {

	switch plugin.Type {
	case AIPluginTypeIDE:
		if plugin.IDE == nil {
			return makeErr("IDE", "'IDE' must have its configuration defined.")
		}
	case AIPluginTypeWebExtension:
		if plugin.WebExtension == nil {
			return makeErr("webExtension", "'WebExtension' must have its configuration defined.")
		}

		if plugin.WebExtension.ChromeID == "" && plugin.WebExtension.EdgeID == "" && plugin.WebExtension.FirefoxID == "" {
			return makeErr("webExtension", "'WebExtension' must have at least one ID defined.")
		}
	}

	return nil
}

var validIndustries = map[string]struct{}{
	"All":                                  {},
	"Technology & software":                {},
	"Financial services & insurance":       {},
	"Healthcare & life sciences":           {},
	"Government & public sector":           {},
	"Education":                            {},
	"Legal & professional services":        {},
	"Telecommunications":                   {},
	"Media & entertainment (incl. gaming)": {},
	"Retail & e-commerce":                  {},
	"Consumer packaged goods":              {},
	"Manufacturing & industrials":          {},
	"Energy & utilities":                   {},
	"Automotive & mobility":                {},
	"Transport, logistics & supply chain":  {},
	"Travel, hospitality & leisure":        {},
	"Real estate & construction":           {},
	"Agriculture & food":                   {},
	"Advertising, marketing & agencies":    {},
	"Nonprofit & NGOs":                     {},
}

// ValidateAIDomainIndustries validates the given list of industry.
func ValidateAIDomainIndustries(attribute string, industries []string) error {

	for i, ind := range industries {
		if _, ok := validIndustries[ind]; !ok {
			return makeErr(attribute, fmt.Sprintf("'%s' (position %d) is not a valid industry", ind, i))
		}
	}

	return nil
}

// ValidateCIDRs validates the given inputs are valid lists of CIDR notations.
func ValidateCIDRs(attribute string, cidrs []string) error {

	if len(cidrs) == 0 {
		return nil
	}

	for i, cidr := range cidrs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return makeErr(attribute, fmt.Sprintf("Invalid CIDR at index %d: %s", i, err))
		}
	}

	return nil
}

var (
	// valid DNS label: LDH (letters, digits, hyphen) with no leading/trailing hyphen, max 63 chars
	validHostnameLabel = `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?`

	// for the egress policies, a valid hostname is:
	// optional leading wildcard followed immediately by a dot (*.|**.), then at least one label, no trailing dot
	validPolicyHostnameRegex = regexp.MustCompile(
		`^(?:(?:\*\*|\*)\.)?(?:` + validHostnameLabel + `\.)*` + validHostnameLabel + `$`,
	)

	// Allow a single label or multiple labels separated by dots; no trailing dot
	validOnePlusLabelsDNSNameRegex = regexp.MustCompile(`^` + validHostnameLabel + `(?:\.` + validHostnameLabel + `)*$`)

	// ACL domain: optional *. or **. prefix, then at least two DNS labels (rejects *.com, **.com)
	validACLHostRegex = regexp.MustCompile(
		`^(?:(?:\*\*|\*)\.)` + // optional wildcard prefix (*. or **.)
			`(?:` + validHostnameLabel + `\.)+` + // at least one intermediate label with dot
			validHostnameLabel + `\.?$`, // final label, optional trailing dot
	)
)

// ValidatePolicyHostnames validates the given hostnames to be valid strings for egress policy usage.
func ValidatePolicyHostnames(attribute string, hostnames []string) error {

	if len(hostnames) == 0 {
		return nil
	}

	for i, hostname := range hostnames {
		if hostname == "" {
			return makeErr(attribute, fmt.Sprintf("Hostname at index %d is empty", i))
		}

		if !validPolicyHostnameRegex.MatchString(hostname) {
			return makeErr(attribute, fmt.Sprintf("Hostname at index %d is an invalid policy hostname: it can have an optional leading wildcard (*.|**.), and must consist of at least one label.", i))
		}
	}

	return nil
}

// ValidateACLHosts validates domain entries for host sets and app component traffic controls.
// Accepts exact FQDNs, *.sub.tld, and **.sub.tld.
// Rejects mid-label wildcards (api.*.example.com) and overly broad wildcards (*.com, **.com).
func ValidateACLHosts(attribute string, hosts []string) error {

	if len(hosts) == 0 {
		return nil
	}

	for i, domain := range hosts {
		if domain == "" {
			return makeErr(attribute, fmt.Sprintf("Host at index %d is empty", i))
		}

		if strings.HasPrefix(domain, "*.") || strings.HasPrefix(domain, "**.") {
			if !validACLHostRegex.MatchString(domain) {
				return makeErr(attribute, fmt.Sprintf("Host at index %d: wildcard hosts require at least two labels after the wildcard prefix", i))
			}
			continue
		}

		// Exact FQDN
		if !validOnePlusLabelsDNSNameRegex.MatchString(domain) {
			return makeErr(attribute, fmt.Sprintf("Host at index %d: invalid FQDN", i))
		}
	}

	return nil
}

// ValidateDNSName validates the given DNS name to be a valid string for a typical DNS name excluding a dotted end.
func ValidateDNSName(attribute, dnsName string) error {

	if dnsName == "" {
		return nil
	}

	if !validOnePlusLabelsDNSNameRegex.MatchString(dnsName) {
		return makeErr(attribute, fmt.Sprintf("DNS name '%s' is an invalid DNS name: it must consist of at least one label.", dnsName))
	}

	return nil
}

// ValidateDNSNames validates the given DNS names to be valid strings for a typical DNS name excluding a dotted end.
func ValidateDNSNames(attribute string, dnsNames []string) error {

	if len(dnsNames) == 0 {
		return nil
	}

	for i, dnsName := range dnsNames {
		if dnsName == "" {
			return makeErr(attribute, fmt.Sprintf("DNS name at index %d is empty", i))
		}

		if !validOnePlusLabelsDNSNameRegex.MatchString(dnsName) {
			return makeErr(attribute, fmt.Sprintf("DNS name at index %d is an invalid DNS name: it must consist of at least one label.", i))
		}
	}

	return nil
}

// ValidateAppGraphQuery validates the app graph query object.
func ValidateAppGraphQuery(appGraphQuery *AppGraphQuery) error {

	if (appGraphQuery.Level == AppGraphQueryLevelFull || appGraphQuery.Level == AppGraphQueryLevelSkeleton) && appGraphQuery.WorkloadGroupSetHash == "" && appGraphQuery.TraceID == "" {
		return makeErr("workloadGroupSetHash", "'WorkloadGroupSetHash' is required when 'Level' is 'Full' or 'Skeleton'.")
	}

	if appGraphQuery.Level == AppGraphQueryLevelAppInventory && appGraphQuery.WorkloadGroupSetHash != "" {
		return makeErr("workloadGroupSetHash", "'WorkloadGroupSetHash' must not be set when 'Level' is 'AppInventory'.")
	}

	return nil
}

// ValidateAppComponentReferences validates the references to app components.
func ValidateAppComponentReferences(attribute string, references []string) error {

	if len(references) == 0 {
		return nil
	}

	m := map[string]struct{}{}
	for _, ref := range references {
		if ref == "" {
			return makeErr(attribute, "Reference cannot be empty")
		}
		if _, ok := m[ref]; ok {
			return makeErr(attribute, fmt.Sprintf("Duplicate reference found: '%s'", ref))
		}
		m[ref] = struct{}{}

		// an app component reference can only have one slash, or no slash when referring to all components
		// and obviously after the split they cannot be empty
		parts := strings.Split(ref, "/")
		if len(parts) > 2 {
			return makeErr(attribute, fmt.Sprintf("Invalid reference '%s': can only contain one slash", ref))
		}
		if len(parts) == 2 {
			if parts[0] == "" {
				return makeErr(attribute, fmt.Sprintf("Invalid reference '%s': app name cannot be empty", ref))
			}
			if parts[1] == "" {
				return makeErr(attribute, fmt.Sprintf("Invalid reference '%s': component name cannot be empty", ref))
			}
		}
		if len(parts) == 1 {
			if parts[0] == "" {
				return makeErr(attribute, "Invalid reference: cannot be empty")
			}
		}
	}

	return nil
}

// ValidateAppSelector validates the app selector object.
func ValidateAppSelector(appSelector *AppSelector) error {

	switch appSelector.Type {
	case AppSelectorTypeKubernetes:
		if appSelector.Kubernetes == nil {
			return makeErr("kubernetes", "Kubernetes app selector must be defined if app selector 'type' is set to 'Kubernetes'.")
		}
		return nil
	case AppSelectorTypeNone:
		if appSelector.Kubernetes != nil {
			return makeErr("kubernetes", "Kubernetes app selector must not be defined if app selector 'type' is set to 'None'.")
		}
		return nil
	default:
		return makeErr("type", fmt.Sprintf("Unknown app selector type '%s'.", appSelector.Type))
	}
}

// ValidateAppComponentSelector validates the app component selector object.
func ValidateAppComponentSelector(appComponentSelector *AppComponentSelector) error {

	switch appComponentSelector.Type {
	case AppComponentSelectorTypeKubernetes:
		if appComponentSelector.Kubernetes == nil {
			return makeErr("kubernetes", "Kubernetes app component selector must be defined if app component selector 'type' is set to 'Kubernetes'.")
		}
		return nil
	case AppComponentSelectorTypeNone:
		if appComponentSelector.Kubernetes != nil {
			return makeErr("kubernetes", "Kubernetes app component selector must not be defined if app component selector 'type' is set to 'None'.")
		}
		return nil
	default:
		return makeErr("type", fmt.Sprintf("Unknown app component selector type '%s'.", appComponentSelector.Type))
	}
}

// ValidateKubernetesWorkloadGroupSelector validates the Kubernetes workload group selector object.
func ValidateKubernetesWorkloadGroupSelector(kubernetesSelector *KubernetesWorkloadGroupSelector) error {

	switch kubernetesSelector.Type {
	case KubernetesWorkloadGroupSelectorTypePod:
		return nil
	case KubernetesWorkloadGroupSelectorTypeDeployment:
		return nil
	case KubernetesWorkloadGroupSelectorTypeStatefulSet:
		return nil
	case KubernetesWorkloadGroupSelectorTypeJob:
		return nil
	case KubernetesWorkloadGroupSelectorTypeCronJob:
		return nil
	case KubernetesWorkloadGroupSelectorTypeDaemonSet:
		return nil
	case KubernetesWorkloadGroupSelectorTypeCustom:
		if kubernetesSelector.Custom == nil {
			return makeErr("custom", "Custom Kubernetes workload group selector must be defined if 'type' is set to 'Custom'.")
		}
		return nil
	default:
		return makeErr("type", fmt.Sprintf("Unknown Kubernetes workload group selector type '%s'.", kubernetesSelector.Type))
	}
}

// ValidateConnectionMonitorSelector validates the connection monitor selector object.
func ValidateConnectionMonitorSelector(selector *ConnectionMonitorSelector) error {

	// NOTE: 'required' on a refList is not enforced by the generated code, so the
	// non-empty check has to happen here.
	if len(selector.WorkloadGroupSetSelectors) == 0 {
		return makeErr("workloadGroupSetSelectors", "At least one workload group set selector must be defined.")
	}

	return nil
}

// ValidateConnectionMonitorWorkloadGroupSetSelector validates the connection monitor
// workload group set selector object.
func ValidateConnectionMonitorWorkloadGroupSetSelector(setSelector *ConnectionMonitorWorkloadGroupSetSelector) error {

	switch setSelector.Type {
	case ConnectionMonitorWorkloadGroupSetSelectorTypeKubernetes:
		if setSelector.Kubernetes == nil {
			return makeErr("kubernetes", "Kubernetes workload group set selector must be defined if connection monitor workload group set selector 'type' is set to 'Kubernetes'.")
		}
		return nil
	default:
		return makeErr("type", fmt.Sprintf("Unknown connection monitor workload group set selector type '%s'.", setSelector.Type))
	}
}

// ValidateConnectionMonitorWorkloadGroupSelector validates the connection monitor
// workload group selector object.
func ValidateConnectionMonitorWorkloadGroupSelector(selector *ConnectionMonitorWorkloadGroupSelector) error {

	switch selector.Type {
	case ConnectionMonitorWorkloadGroupSelectorTypeKubernetes:
		if selector.Kubernetes == nil {
			return makeErr("kubernetes", "Kubernetes workload group selector must be defined if connection monitor workload group selector 'type' is set to 'Kubernetes'.")
		}
		return nil
	default:
		return makeErr("type", fmt.Sprintf("Unknown connection monitor workload group selector type '%s'.", selector.Type))
	}
}

// ValidateAppReport validates the app report object.
func ValidateAppReport(appReport *AppReport) error {
	if len(appReport.ConnectionReports) == 0 && len(appReport.DNSReports) == 0 {
		return makeErr("connectionReports", "At least one connection report or DNS report must be provided")
	}
	return nil
}

func validateWorkloadHash(label, hash, field string, isSet bool) error {
	if label == "" && hash == "" {
		return nil
	}
	if label == "" || hash == "" {
		return makeErr(field, "workload group label and hash must both be set or both be empty")
	}
	expectedWGS := WorkloadGroupSetHashFromLabel(label)
	expectedWG := WorkloadGroupHashFromLabel(label)
	if isSet {
		if expectedWGS != hash {
			return makeErr(field, "workload group set hash does not match the provided label")
		}
		return nil
	}
	if expectedWG != hash {
		return makeErr(field, "workload group hash does not match the provided label")
	}
	return nil
}

// ValidateDestination validates the destination object.
func ValidateDestination(destination *Destination) error {
	if err := validateWorkloadHash(destination.WorkloadGroupLabel, destination.WorkloadGroupHash, "workloadGroupHash", false); err != nil {
		return err
	}
	if err := validateWorkloadHash(destination.WorkloadGroupSetLabel, destination.WorkloadGroupSetHash, "workloadGroupSetHash", true); err != nil {
		return err
	}
	return nil
}

// ValidateDNSReport validates the DNS report object.
func ValidateDNSReport(dnsReport *DNSReport) error {
	if err := validateWorkloadHash(dnsReport.WorkloadGroupLabel, dnsReport.WorkloadGroupHash, "workloadGroupHash", false); err != nil {
		return err
	}
	if err := validateWorkloadHash(dnsReport.WorkloadGroupSetLabel, dnsReport.WorkloadGroupSetHash, "workloadGroupSetHash", true); err != nil {
		return err
	}
	return nil
}

// ValidateConnectionReport validates the connection report object.
func ValidateConnectionReport(connectionReport *ConnectionReport) error {

	if err := validateWorkloadHash(connectionReport.WorkloadGroupLabel, connectionReport.WorkloadGroupHash, "workloadGroupHash", false); err != nil {
		return err
	}
	if err := validateWorkloadHash(connectionReport.WorkloadGroupSetLabel, connectionReport.WorkloadGroupSetHash, "workloadGroupSetHash", true); err != nil {
		return err
	}
	return nil

}

// ValidateEgressPolicy validates the egress policy object.
func ValidateEgressPolicy(egressPolicy *EgressPolicy) error {

	if len(egressPolicy.ExcludedUserClaims) > 0 && len(egressPolicy.UserClaims) == 0 {
		return makeErr("excludedUserClaims", "'excludedUserClaims' can only be set when 'userClaims' is also set")
	}

	// A tool cannot be picked before its server: scopes only restrict servers
	// the providers list already chose. An empty list reaches every provider, so
	// there is nothing to check against.
	providers := make(map[string]struct{}, len(egressPolicy.Providers))
	for _, provider := range egressPolicy.Providers {
		providers[provider] = struct{}{}
	}

	for i, scope := range egressPolicy.MCPScopes {

		if scope == nil || scope.Name == "" {
			return makeErr(fmt.Sprintf("MCPScopes/%d/name", i), "'MCPScopes' requires a server name on every entry")
		}

		if _, ok := providers[scope.Name]; len(providers) > 0 && !ok {
			return makeErr(
				fmt.Sprintf("MCPScopes/%d/name", i),
				fmt.Sprintf("'MCPScopes' can only restrict a server listed in 'providers', and '%s' is not", scope.Name),
			)
		}

		for j, tool := range scope.Tools {

			// A null tool is reported by ValidateMCPServerScope.
			if tool == nil {
				continue
			}

			if egressPolicy.Action != EgressPolicyActionAllow && len(tool.Arguments) > 0 {
				return makeErr(fmt.Sprintf("MCPScopes/%d/tools/%d/arguments", i, j), fmt.Sprintf("you cannot condition tool arguments if the access decision is '%s'", egressPolicy.Action))
			}
		}
	}

	return nil
}

// ValidateIngressPolicy validates the ingress policy object.
func ValidateIngressPolicy(ingressPolicy *IngressPolicy) error {
	// UNIFIED TODO: validate the policy itself, but for now we just want to make sure that the app component is not used in multiple policies

	if len(ingressPolicy.ExcludedUserClaims) > 0 && len(ingressPolicy.UserClaims) == 0 {
		return makeErr("excludedUserClaims", "'excludedUserClaims' can only be set when 'userClaims' is also set")
	}

	return nil
}

// ValidateOrgSetting validates the orgsetting object
func ValidateOrgSetting(o *OrgSettings) error {

	if strings.ContainsAny(o.ConsentMessage, "`") {
		return makeErr("consentMessage", "The consent message must not contain any backtick ('`')")
	}

	if o.ConsentReminderIntervalDays < 0 {
		return makeErr(
			"consentReminderIntervalDays",
			"Attribute 'consentReminderIntervalDays' must not be negative",
		)
	}

	return nil
}

// ValidateOSProbe validates an OS probe on its own. A probe must be one the
// endpoint agent can use: the fields it needs and the shape of its paths
// follow what the agent reads for its type, as the base probes do.
func ValidateOSProbe(probe *OSProbe) error {

	if probe.Type == OSProbeTypeProcess {
		if len(probe.Aliases) == 0 {
			return makeErr("aliases", "A Process probe needs 'aliases': the process names to look for")
		}
		if len(probe.Paths) != 0 {
			return makeErr("paths", "A Process probe has no 'paths': it only matches on 'aliases'")
		}
	} else if len(probe.Paths) == 0 {
		return makeErr("paths", fmt.Sprintf("A %s probe needs 'paths'", probe.Type))
	}

	// The aliases of plugin probes are filled in from the AI plugins catalog.
	if (probe.Type == OSProbeTypePluginIDE || probe.Type == OSProbeTypePluginBrowser) && len(probe.Aliases) != 0 {
		return makeErr("aliases", fmt.Sprintf("A %s probe has no 'aliases': they come from the AI plugins catalog", probe.Type))
	}

	if err := validateOSProbeAliases(probe.Type, probe.Aliases); err != nil {
		return err
	}

	return validateOSProbePaths(probe.Type, probe.Paths)
}

// validateOSProbeAliases checks the aliases of a probe. The agent uses an alias
// as it is: it matches it, lowercased, against process names, and hands it to
// 'which' as an argument. So the value is judged untrimmed.
func validateOSProbeAliases(probeType OSProbeTypeValue, aliases []string) error {

	seen := make(map[string]struct{}, len(aliases))
	for i, alias := range aliases {

		switch {
		case strings.TrimSpace(alias) == "":
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: must not be empty", i))
		case alias != strings.TrimSpace(alias):
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: '%s' must not start or end with whitespace", i, alias))
		case strings.ContainsAny(alias, `"'`):
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: '%s' must not contain quotes", i, alias))
		case strings.HasPrefix(alias, "-"):
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: '%s' must not start with '-'", i, alias))
		case probeType == OSProbeTypeProcess && strings.ContainsAny(alias, `/\`):
			// The agent matches a Process alias against process names, which have no path.
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: '%s' must be a process name, not a path", i, alias))
		}

		key := strings.ToLower(alias)
		if _, ok := seen[key]; ok {
			return makeErr("aliases", fmt.Sprintf("aliases[%d]: '%s' is listed more than once", i, alias))
		}
		seen[key] = struct{}{}
	}

	return nil
}

// osProbeDrive is a Windows drive at the start of a path, once '\' is read as '/'.
var osProbeDrive = regexp.MustCompile(`^[A-Za-z]:/`)

// validateOSProbePaths checks the paths of a probe. The agent trims the spaces
// around a path and reads a '\' as a '/', so a path is judged the same way, and
// Windows paths ('C:\Program Files\App', '~\AppData\Local\App') work too.
func validateOSProbePaths(probeType OSProbeTypeValue, paths []string) error {

	seen := make(map[string]struct{}, len(paths))
	for i, path := range paths {

		trimmed := strings.TrimSpace(path)
		slashed := strings.ReplaceAll(trimmed, `\`, "/")

		// What is below the root: '/' (the system drive on Windows), '~/' (the user's
		// home) or a drive.
		var belowRoot string
		var rooted bool
		switch {
		case strings.HasPrefix(slashed, "~/"):
			belowRoot, rooted = slashed[2:], true
		case osProbeDrive.MatchString(slashed):
			belowRoot, rooted = slashed[3:], true
		case strings.HasPrefix(slashed, "/"):
			belowRoot, rooted = slashed[1:], true
		}

		lastSegment := slashed[strings.LastIndex(slashed, "/")+1:]
		firstSegment, afterFirst, _ := strings.Cut(strings.TrimLeft(belowRoot, "/"), "/")

		switch {
		case trimmed == "":
			return makeErr("paths", fmt.Sprintf("paths[%d]: must not be empty", i))
		case strings.ContainsAny(trimmed, `"'`):
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must not contain quotes", i, trimmed))
		case strings.HasPrefix(slashed, "//"):
			// The agent reads it as a folder of the system drive, not as a network share.
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must not be a network path", i, trimmed))
		case !rooted:
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must start with '/', '~/' or a drive such as 'C:/' ('\\' works as '/')", i, trimmed))
		case slices.ContainsFunc(strings.Split(slashed, "/"), func(s string) bool { return s == "." || s == ".." }):
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must not contain '.' or '..' segments", i, trimmed))
		case strings.Trim(belowRoot, "/") == "":
			// The agent crawls a Skill path to any depth, and an App path that exists marks
			// the app as installed: the root or the home folder means the whole disk or
			// every user.
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must point below the root, a drive or the home folder", i, trimmed))
		case lastSegment != "" && strings.Trim(lastSegment, "*") == "":
			// The agent matches a '*' as the prefix before it. With none, an App or Skill
			// path is the folder itself and a browser path names no file, though it reads
			// as everything in the folder.
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must have a name before its last '*' (e.g. 'MyApp*', end at a folder or a file)", i, trimmed))
		case strings.Contains(firstSegment, "*") && strings.Trim(afterFirst, "/") != "":
			// A '*' right under the root or the home folder, with more of the path after it,
			// matches every folder there, e.g. each user's home for a browser profile path.
			// A name prefix there ('/Apps*', '~/.claude*') is fine: it matches one entry.
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must name a folder before its first '*'", i, trimmed))
		}

		switch probeType {
		case OSProbeTypeApp, OSProbeTypeSkill:
			// The agent only expands a '*' that ends the path.
			if strings.Contains(strings.TrimSuffix(slashed, "*"), "*") {
				return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' may only have a '*' at its end", i, trimmed))
			}
		case OSProbeTypePluginIDE:
			// The agent reads the file at the path as is, so a '*' in its name matches nothing.
			if strings.Contains(lastSegment, "*") {
				return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must end with the file listing the extensions, with no '*' in its name", i, trimmed))
			}
		case OSProbeTypePluginBrowser:
			// The agent crawls the profiles before the '*' for the file after it.
			// The last segment is the file name it reads as is, so a '*' there matches nothing.
			if !strings.Contains(slashed, "*") {
				return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must have a '*' for the browser profiles", i, trimmed))
			}
			if strings.Contains(lastSegment, "*") {
				return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' must have the file after the '*' of the profiles, e.g. '.../*/Preferences'", i, trimmed))
			}
		}

		if _, ok := seen[slashed]; ok {
			return makeErr("paths", fmt.Sprintf("paths[%d]: '%s' is listed more than once", i, trimmed))
		}
		seen[slashed] = struct{}{}
	}

	return nil
}

// The IBAC exploit, under its current and former names.
const (
	ExploitIntentMismatch     = "intent_mismatch"
	ExploitIntentToolMismatch = "intent_tool_mismatch"
)

// HasToolMisalignmentExploit reports whether the moderation matches the IBAC exploit.
func HasToolMisalignmentExploit(moderation *Moderation) bool {

	for _, p := range moderation.Predicates {
		if p.Key != PredicateKeyExploits {
			continue
		}
		if p.Operator != PredicateOperatorAny && p.Operator != PredicateOperatorEquals {
			continue
		}
		for _, v := range p.Values {
			if v == ExploitIntentMismatch || v == ExploitIntentToolMismatch {
				return true
			}
		}
	}

	return false
}

// ValidateToolMisalignmentExploit validates the ToolUses predicates scoping IBAC.
// The attribute is the path of the moderation, like request/moderations/0.
func ValidateToolMisalignmentExploit(moderation *Moderation, attribute string) error {

	if !HasToolMisalignmentExploit(moderation) {
		return nil
	}

	for i, p := range moderation.Predicates {

		if p.Key != PredicateKeyToolUses {
			continue
		}

		switch p.Operator {
		case PredicateOperatorNotEmpty:
			continue
		case PredicateOperatorAny, PredicateOperatorEquals:
			if len(p.Values) > 0 {
				continue
			}
			return makeErr(
				fmt.Sprintf("%s/predicates/%d", attribute, i),
				"With the tool misalignment exploit, Tool Use must list at least one tool. Leave it out to watch every tool",
			)
		}

		return makeErr(
			fmt.Sprintf("%s/predicates/%d", attribute, i),
			fmt.Sprintf(
				"With the tool misalignment exploit, Tool Use must use the '%s', '%s' or '%s' operator. Leave it out to watch every tool",
				PredicateOperatorAny,
				PredicateOperatorEquals,
				PredicateOperatorNotEmpty,
			),
		)
	}

	return nil
}

// ValidateProviderUsageReport validates the entire provider usage report object.
func ValidateProviderUsageReport(report *ProviderUsageReport) error {

	if report.GroupBy == ProviderUsageReportGroupByProvider && len(report.TeamNames) > 0 {
		return makeErr("teamNames", "teamNames filter cannot be used when groupBy is Provider")
	}

	if report.GroupBy == ProviderUsageReportGroupByTeam && len(report.ProviderNames) > 0 {
		return makeErr("providerNames", "providerNames filter cannot be used when groupBy is Team")
	}

	return nil
}

// ValidateRevocation validates the goven given revocation.
func ValidateRevocation(rev *Revocation) error {

	if !rev.Expiration.IsZero() && rev.ExpirationRel != "" {
		return makeErr("expiration", "expirationRel cannot be set if expiration is also set.")
	}

	if !rev.IssuedBefore.IsZero() && rev.IssuedBeforeRel != "" {
		return makeErr("issuedBefore", "issuedBeforeRel cannot be set if issuedBefore is also set.")
	}

	if !rev.ActiveAfter.IsZero() && rev.ActiveAfterRel != "" {
		return makeErr("activeAfter", "activeAfterRel cannot be set if activeAfter is also set.")
	}

	if len(rev.Subject) == 0 && rev.TokenID == "" {
		return makeErr("tokenID", "If subject is empty, tokenID must be set")
	}

	if len(rev.Subject) != 0 && rev.TokenID != "" {
		return makeErr("tokenID", "If tokenID is empty, subject must be empty")
	}
	return nil
}

func makeErr(attribute string, message string) elemental.Error {

	err := elemental.NewError(
		"Validation Error",
		message,
		"api",
		http.StatusUnprocessableEntity,
	)

	if attribute != "" {
		err.Data = map[string]any{"attribute": attribute}
	}

	return err
}

// ValidateGatewaySlugs validates the route slugs of a Gateway
func ValidateGatewaySlugs(attribute string, slugs SlugsList) error {
	seen := make(map[string]struct{}, len(slugs))
	for i, s := range slugs {
		if !strings.HasPrefix(s.Route, "/") {
			return makeErr(attribute, fmt.Sprintf("slug[%d]: route must start with '/'", i))
		}
		if strings.HasSuffix(s.Route, "/") {
			return makeErr(attribute, fmt.Sprintf("slug[%d]: route must not have a trailing '/'", i))
		}
		if _, dup := seen[s.Route]; dup {
			return makeErr(attribute, fmt.Sprintf("slug[%d]: duplicate route %q", i, s.Route))
		}
		seen[s.Route] = struct{}{}
	}
	return nil
}

func ValidateAppComponentEgressPolicies(attribute string, policies []*EgressPolicy) error {

	if len(policies) == 0 {
		return nil
	}

	policyNames := make(map[string]int, len(policies))
	for i, policy := range policies {
		if idx, ok := policyNames[policy.Name]; ok {
			return makeErr(attribute, fmt.Sprintf("policy[%d]: egress policy with same name exists at index %d", i, idx))
		}
		policyNames[policy.Name] = i
	}

	return nil
}

func ValidateAppComponentIngressPolicies(attribute string, policies []*IngressPolicy) error {

	if len(policies) == 0 {
		return nil
	}

	policyNames := make(map[string]int, len(policies))
	for i, policy := range policies {
		if idx, ok := policyNames[policy.Name]; ok {
			return makeErr(attribute, fmt.Sprintf("policy[%d]: ingress policy with same name exists at index %d", i, idx))
		}
		policyNames[policy.Name] = i
	}

	return nil
}

func ValidateAIGatewayConnector(connector *AIGatewayConnector) error {

	if connector.Type == AIGatewayConnectorTypeLLM && connector.Route == "" {
		return makeErr("route", "route must be set for LLM connectors")
	}

	if connector.Type == AIGatewayConnectorTypeMCP && connector.Route != "" {
		return makeErr("route", "route must not be set for MCP connectors")
	}

	if connector.Type == AIGatewayConnectorTypeWebhookIntegration {

		if connector.WebhookIntegration == "" {
			return makeErr("webhookIntegration", "webhookIntegration must be set for WebhookIntegration connectors")
		}

		// The route is the base path the integration's own routes hang off, so
		// without it the integration has no URL.
		if connector.Route == "" {
			return makeErr("route", "route must be set for WebhookIntegration connectors")
		}

		// A WebhookIntegration connector is called by a third party rather than
		// proxying to an upstream, so everything describing an upstream is
		// meaningless on it and silently ignoring it would hide a mistake.
		if connector.UpstreamURL != "" {
			return makeErr("upstreamURL", "upstreamURL must not be set for WebhookIntegration connectors: they have no upstream")
		}

		if connector.ClientID != "" {
			return makeErr("clientID", "clientID must not be set for WebhookIntegration connectors: they have no upstream")
		}

		if connector.ClientSecret != "" {
			return makeErr("clientSecret", "clientSecret must not be set for WebhookIntegration connectors: they have no upstream")
		}

		if len(connector.ProviderTokenPools) > 0 {
			return makeErr("providerTokenPools", "providerTokenPools must not be set for WebhookIntegration connectors: they have no upstream")
		}

		// Here provider and appComponent are the policy target to fall back to
		// when the webhook payload does not identify one. Naming neither is a
		// legitimate choice: it makes a payload we cannot place fail, and the
		// configured fail close behavior decide, rather than have it silently
		// attributed to a default.
		if connector.Provider != "" && connector.AppComponent != "" {
			return makeErr("appComponent", "only one of provider or appComponent can be set")
		}

	} else {

		if connector.WebhookIntegration != "" {
			return makeErr("webhookIntegration", fmt.Sprintf("webhookIntegration must not be set for %s connectors", connector.Type))
		}

		if connector.WebhookIntegrationConfig != nil {
			return makeErr("webhookIntegrationConfig", fmt.Sprintf("webhookIntegrationConfig must not be set for %s connectors", connector.Type))
		}

		if (connector.Provider == "") == (connector.AppComponent == "") {
			return makeErr("appComponent", "one of provider or appComponent must be set")
		}
	}

	if connector.WebhookIntegrationConfig != nil {
		if err := connector.WebhookIntegrationConfig.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateWebhookIntegration validates the given WebhookIntegration.
func ValidateWebhookIntegration(integration *WebhookIntegration) error {

	if len(integration.Extractors) == 0 {
		return makeErr("extractors", "a webhook integration must define at least one extractor")
	}

	names := map[string]int{}
	routes := map[string]int{}

	for i, extractor := range integration.Extractors {

		if extractor == nil {
			return makeErr(fmt.Sprintf("extractors/%d", i), "extractor must not be null")
		}

		// Each extractor's own validation runs in the generated Validate(), which
		// adds `extractors/N` to the path of its errors.

		if j, ok := names[extractor.Name]; ok {
			return makeErr(
				fmt.Sprintf("extractors/%d/name", i),
				fmt.Sprintf("name '%s' is already used by extractor %d", extractor.Name, j),
			)
		}
		names[extractor.Name] = i

		// Two extractors answering the same method and path means the one that
		// runs depends on ordering, which for a guardrail is not a detail worth
		// leaving to chance.
		route := fmt.Sprintf("%s %s", extractor.Method, extractor.Path)
		if j, ok := routes[route]; ok {
			return makeErr(
				fmt.Sprintf("extractors/%d/path", i),
				fmt.Sprintf("method and path '%s' is already served by extractor %d", route, j),
			)
		}
		routes[route] = i
	}

	return nil
}

var (
	// appComponentNotation matches an app component written project:app/component.
	// It is the allowed_chars of fallbackAppComponent, which is never a template.
	appComponentNotation = regexp.MustCompile(`^[a-zA-Z0-9-_@.]+:[a-zA-Z0-9-_]+/[a-zA-Z0-9-_]+$`)

	// webhookVariableName matches the name of a webhook integration variable. It
	// is the allowed_chars of webhookintegrationvariable.name.
	webhookVariableName = regexp.MustCompile(`^[a-zA-Z0-9][^= ]*$`)

	// webhookSettingName matches the name of a webhook integration setting.
	webhookSettingName = regexp.MustCompile(`^[a-zA-Z0-9][^ ]*$`)

	// appComponentTemplateFuncs stubs the functions an app component template can
	// call besides the built-in ones, so a template can be parsed and checked. The
	// gateway provides the implementations under the same names.
	appComponentTemplateFuncs = template.FuncMap{
		"var":          func(string) (string, error) { return "", nil },
		"vars":         func(string) []string { return nil },
		"matched":      func(string) (string, error) { return "", nil },
		"regex":        func(string, string) (string, error) { return "", nil },
		"regexReplace": func(string, string, string) (string, error) { return "", nil },
	}
)

// ValidateWebhookAppComponent validates the appComponent of a webhook app component
// mapping: it must parse as a template that only calls known functions and gives
// regex and regexReplace string literal patterns that compile, and it must be
// written project:app/component when it has no template actions.
func ValidateWebhookAppComponent(attribute string, appComponent string) error {

	tmpl, err := template.New(attribute).Funcs(appComponentTemplateFuncs).Parse(appComponent)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("'%s' is not a valid template: %s", appComponent, err))
	}

	templates := tmpl.Templates()
	if len(templates) <= 1 && (tmpl.Tree == nil || !slices.ContainsFunc(
		tmpl.Root.Nodes,
		func(n parse.Node) bool { return n.Type() != parse.NodeText },
	)) {
		if !appComponentNotation.MatchString(appComponent) {
			return makeErr(attribute, fmt.Sprintf("'%s' must be written project:app/component", appComponent))
		}
		return nil
	}

	for _, t := range templates {
		if t.Tree == nil {
			continue
		}
		if err := checkAppComponentTemplateNode(t.Root); err != nil {
			return makeErr(attribute, fmt.Sprintf("'%s' is not a valid template: %s", appComponent, err))
		}
	}

	return nil
}

// checkAppComponentTemplateNode walks a parsed app component template and checks
// every call to regex and regexReplace.
func checkAppComponentTemplateNode(node parse.Node) error {

	switch n := node.(type) {

	case *parse.ListNode:
		if n == nil {
			return nil
		}
		for _, child := range n.Nodes {
			if err := checkAppComponentTemplateNode(child); err != nil {
				return err
			}
		}

	case *parse.ActionNode:
		return checkAppComponentTemplateNode(n.Pipe)

	case *parse.IfNode:
		return checkAppComponentTemplateBranch(&n.BranchNode)

	case *parse.RangeNode:
		return checkAppComponentTemplateBranch(&n.BranchNode)

	case *parse.WithNode:
		return checkAppComponentTemplateBranch(&n.BranchNode)

	case *parse.TemplateNode:
		return checkAppComponentTemplateNode(n.Pipe)

	case *parse.PipeNode:
		if n == nil {
			return nil
		}
		for _, cmd := range n.Cmds {
			if err := checkAppComponentTemplateNode(cmd); err != nil {
				return err
			}
		}

	case *parse.CommandNode:
		// regex and regexReplace need a string literal pattern that compiles, and
		// regexReplace a string literal replacement, so they are checked here.
		if ident, ok := n.Args[0].(*parse.IdentifierNode); ok && (ident.Ident == "regex" || ident.Ident == "regexReplace") {
			var pattern *parse.StringNode
			if len(n.Args) > 1 {
				pattern, _ = n.Args[1].(*parse.StringNode)
			}
			if pattern == nil {
				return fmt.Errorf("%s needs a string literal pattern", ident.Ident)
			}
			if _, err := regexp.Compile(pattern.Text); err != nil {
				return fmt.Errorf("%s pattern %s does not compile: %w", ident.Ident, pattern.Quoted, err)
			}
			if ident.Ident == "regexReplace" {
				if len(n.Args) < 3 {
					return fmt.Errorf("regexReplace needs a string literal replacement")
				}
				if _, ok := n.Args[2].(*parse.StringNode); !ok {
					return fmt.Errorf("regexReplace needs a string literal replacement")
				}
			}
		}
		for _, arg := range n.Args {
			if err := checkAppComponentTemplateNode(arg); err != nil {
				return err
			}
		}

	case *parse.ChainNode:
		return checkAppComponentTemplateNode(n.Node)
	}

	return nil
}

// checkAppComponentTemplateBranch checks the pipeline and both lists of an if,
// range or with node.
func checkAppComponentTemplateBranch(n *parse.BranchNode) error {

	if err := checkAppComponentTemplateNode(n.Pipe); err != nil {
		return err
	}

	if err := checkAppComponentTemplateNode(n.List); err != nil {
		return err
	}

	return checkAppComponentTemplateNode(n.ElseList)
}

// ValidateWebhookAppComponentMappingMatch validates the match of a webhook app
// component mapping: the key of every entry must be a valid variable name.
func ValidateWebhookAppComponentMappingMatch(attribute string, match [][]string) error {

	for _, tags := range match {
		for _, tag := range tags {
			key, _, _ := strings.Cut(tag, "=")
			if !webhookVariableName.MatchString(key) {
				return makeErr(
					attribute,
					fmt.Sprintf("the key of '%s' must start with an alphanumeric character and contain neither '=' nor spaces", tag),
				)
			}
		}
	}

	return nil
}

// ValidateWebhookAppComponentMappings validates a list of webhook app component
// mappings: no two of them may have the same appComponent.
func ValidateWebhookAppComponentMappings(attribute string, mappings []*WebhookAppComponentMapping) error {

	seen := map[string]int{}

	for i, mapping := range mappings {

		if mapping == nil {
			continue
		}

		if j, ok := seen[mapping.AppComponent]; ok {
			return makeErr(
				fmt.Sprintf("%s/%d/appComponent", attribute, i),
				fmt.Sprintf("duplicate appComponent '%s', already used by mapping %d", mapping.AppComponent, j),
			)
		}
		seen[mapping.AppComponent] = i
	}

	return nil
}

// ValidateWebhookIntegrationVariables validates the variables of a webhook
// integration: no entry may be null, and each must be named after its key.
func ValidateWebhookIntegrationVariables(attribute string, variables map[string]*WebhookIntegrationVariable) error {

	for _, key := range slices.Sorted(maps.Keys(variables)) {

		variable := variables[key]

		if variable == nil {
			return makeErr(fmt.Sprintf("%s/%s", attribute, key), "variable must not be null")
		}

		if variable.Name != key {
			return makeErr(
				fmt.Sprintf("%s/%s/name", attribute, key),
				fmt.Sprintf("name '%s' must be the key '%s'", variable.Name, key),
			)
		}
	}

	return nil
}

// ValidateWebhookIntegrationSettings validates the settings a webhook integration
// declares: no entry may be null, and each must be named after its key.
func ValidateWebhookIntegrationSettings(attribute string, settings map[string]*WebhookIntegrationSetting) error {

	for _, key := range slices.Sorted(maps.Keys(settings)) {

		setting := settings[key]

		if setting == nil {
			return makeErr(fmt.Sprintf("%s/%s", attribute, key), "setting must not be null")
		}

		if setting.Name != key {
			return makeErr(
				fmt.Sprintf("%s/%s/name", attribute, key),
				fmt.Sprintf("name '%s' must be the key '%s'", setting.Name, key),
			)
		}
	}

	return nil
}

// ValidateWebhookIntegrationSetting validates a setting a webhook integration
// declares: when it has a validation, its default value must match it. A
// validation that does not compile is reported by $regexp on the attribute.
func ValidateWebhookIntegrationSetting(setting *WebhookIntegrationSetting) error {

	if setting.Validation != "" {
		if re, err := regexp.Compile(setting.Validation); err == nil && !re.MatchString(setting.DefaultValue) {
			return makeErr(
				"defaultValue",
				fmt.Sprintf("default value '%s' does not match the validation '%s'", setting.DefaultValue, setting.Validation),
			)
		}
	}

	return nil
}

// ValidateWebhookSettings validates the settings of a webhook integration's
// configuration on a connector: every setting name must start with an
// alphanumeric character and contain no spaces.
func ValidateWebhookSettings(attribute string, settings map[string]string) error {

	for _, key := range slices.Sorted(maps.Keys(settings)) {
		if !webhookSettingName.MatchString(key) {
			return makeErr(
				fmt.Sprintf("%s/%s", attribute, key),
				"setting names must start with an alphanumeric character and contain no spaces",
			)
		}
	}

	return nil
}

// ValidateWebhookIntegrationConfig validates the given WebhookIntegrationConfig.
func ValidateWebhookIntegrationConfig(config *WebhookIntegrationConfig) error {

	if config == nil {
		return nil
	}

	if config.RedactContentBypass && !config.RedactContent {
		return makeErr("redactContentBypass", "redactContentBypass has no effect unless redactContent is also set")
	}

	if config.FallbackMappingOnError && config.FallbackAppComponent == "" {
		return makeErr("fallbackMappingOnError", "fallbackMappingOnError has no effect unless fallbackAppComponent is also set")
	}

	return nil
}

func ValidateRSAKey(attribute string, key string) error {

	if key == "" {
		return nil
	}

	if _, err := cryptoutil.ParseRSAPublicKey(key); err != nil {
		return makeErr(attribute, fmt.Sprintf("invalid RSA public key: %s", err.Error()))
	}
	return nil
}

// Data Sink validation: spec-generated checks handle required fields, enums,
// string shapes and lengths. Custom checks handle cross-field rules,
// selector lists and nonnegative counters.

// Limits on selector values.
const (
	dataSinkMaxSelectorValues = 100
	dataSinkMaxSelectorLength = 256
)

var (
	dataSinkProviderTypes = []string{"LLM", "MCPServer"}
	dataSinkProcessors    = []string{"Proxy", "API", "Gateway"}
	dataSinkDecisions     = []string{
		string(ProxyRoundtripDecisionAllow),
		string(ProxyRoundtripDecisionAsk),
		string(ProxyRoundtripDecisionBypassed),
		string(ProxyRoundtripDecisionDeny),
		string(ProxyRoundtripDecisionError),
		string(ProxyRoundtripDecisionForbiddenUser),
		string(ProxyRoundtripDecisionNotApplicable),
		string(ProxyRoundtripDecisionRedirected),
		string(ProxyRoundtripDecisionReport),
		string(ProxyRoundtripDecisionSkipped),
		string(ProxyRoundtripDecisionUpstreamError),
	}
)

// ValidateDataSink validates a DataSink on its own.
func ValidateDataSink(ds *DataSink) error {

	if ds.AccessLogs == nil && ds.AgenticLogs == nil && ds.AccessMetrics == nil && ds.AgenticMetrics == nil {
		return makeErr("accessLogs", "At least one dataset must be selected: accessLogs, agenticLogs, accessMetrics or agenticMetrics")
	}

	if ds.Type == DataSinkTypeS3 && ds.S3 == nil {
		return makeErr("s3", "Attribute 's3' is required when type is S3")
	}

	return nil
}

// ValidateDataSinkDecisions validates a decision selector attribute.
func ValidateDataSinkDecisions(attribute string, values []string) error {
	return validateSelectorEnum(attribute, values, dataSinkDecisions)
}

// ValidateDataSinkProviderTypes validates a provider type selector attribute.
func ValidateDataSinkProviderTypes(attribute string, values []string) error {
	return validateSelectorEnum(attribute, values, dataSinkProviderTypes)
}

// ValidateDataSinkProcessors validates a processor selector attribute.
func ValidateDataSinkProcessors(attribute string, values []string) error {
	return validateSelectorEnum(attribute, values, dataSinkProcessors)
}

func validateSelectorEnum(attribute string, values []string, allowed []string) error {

	if len(values) > len(allowed) {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' has too many values", attribute))
	}
	for _, v := range values {
		if !slices.Contains(allowed, v) {
			return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains '%s'; allowed values: %s", attribute, v, strings.Join(allowed, ", ")))
		}
	}
	return nil
}

// ValidateDataSinkSelectorStrings checks customer strings that become data in the
// export filter. They are encoded as JSON literals there, never as code; on top
// of that, '$' is refused because the export pipeline would expand '${...}'.
// JSON encoding escapes control characters; Avi must check project existence.
func ValidateDataSinkSelectorStrings(attribute string, values []string) error {

	if len(values) > dataSinkMaxSelectorValues {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must have at most %d values", attribute, dataSinkMaxSelectorValues))
	}
	for _, v := range values {
		if err := ValidateDataSinkString(attribute, v); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDataSinkString validates one customer string that ends up in the
// export configuration.
func ValidateDataSinkString(attribute string, v string) error {

	switch {
	case v == "" || strings.TrimSpace(v) != v:
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains an empty value or one with leading or trailing spaces", attribute))
	case len(v) > dataSinkMaxSelectorLength:
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains a value longer than %d characters", attribute, dataSinkMaxSelectorLength))
	case strings.ContainsRune(v, '$'):
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' contains '$', which is not allowed", attribute))
	}
	return nil
}

// ValidateDataSinkCheck validates a connection check request.
func ValidateDataSinkCheck(check *DataSinkCheck) error {

	switch {
	case check.DataSinkID == "" && check.S3 == nil:
		return makeErr("dataSinkID", "Give 'dataSinkID' or an unsaved destination ('s3')")
	case check.DataSinkID == "" && check.S3.SecretAccessKey == "":
		return makeErr("s3", "An unsaved destination needs its 'secretAccessKey'")
	}
	return nil
}

// ValidateDataSinkBackfill validates a backfill on its own. The range is in
// event time; bounds that depend on the current time or on log retention are
// checked by the processor. Datasets and filters are inherited from the sink.
func ValidateDataSinkBackfill(bf *DataSinkBackfill) error {

	if !bf.StartTime.Before(bf.EndTime) {
		return makeErr("endTime", "Attribute 'endTime' must be after 'startTime'")
	}
	return nil
}

// ValidateDataSinkRun validates a run on its own.
func ValidateDataSinkRun(run *DataSinkRun) error {

	switch run.Kind {
	case DataSinkRunKindBackfill:
		if run.BackfillID == "" {
			return makeErr("backfillID", "A Backfill run needs 'backfillID'")
		}
	case DataSinkRunKindScheduled:
		if run.BackfillID != "" {
			return makeErr("backfillID", "A Scheduled run has no 'backfillID'")
		}
	}

	// The pinned generator only emits min_value checks for positive minima,
	// so min_value: 0 would not reject negative counters.
	for name, v := range map[string]int{
		"attempts": run.Attempts, "bytesWritten": run.BytesWritten, "definitionVersion": run.DefinitionVersion,
		"filesWritten": run.FilesWritten, "revision": run.Revision, "rowsDropped": run.RowsDropped,
		"rowsRead": run.RowsRead, "rowsWritten": run.RowsWritten,
	} {
		if v < 0 {
			return makeErr(name, fmt.Sprintf("Attribute '%s' must not be negative", name))
		}
	}

	// Required timestamps are checked by generated validation. Here only the
	// relationships between them are checked; endTime may be empty on a retry.
	if !run.RangeStart.Before(run.RangeEnd) {
		return makeErr("rangeEnd", "Attribute 'rangeEnd' must be after 'rangeStart'")
	}
	if !run.EndTime.IsZero() && run.EndTime.Before(run.StartTime) {
		return makeErr("endTime", "Attribute 'endTime' cannot be before 'startTime'")
	}
	return nil
}

// maxMaskingKeepCharacters bounds the characters a masking policy keeps.
const maxMaskingKeepCharacters = 64

// ValidateMaskingPolicy validates the given MaskingPolicy.
func ValidateMaskingPolicy(policy *MaskingPolicy) error {

	// One byte, so a masked value keeps its byte length.
	if len(policy.Character) != 1 || policy.Character[0] < '!' || policy.Character[0] > '~' {
		return makeErr("character", fmt.Sprintf("must be one printable ASCII character, got '%s'", policy.Character))
	}

	if policy.First < 0 {
		return makeErr("first", "must not be negative")
	}

	if policy.Last < 0 {
		return makeErr("last", "must not be negative")
	}

	if policy.Mode == MaskingPolicyModeHide && policy.First == 0 && policy.Last == 0 {
		return makeErr("first", "Hide masks nothing when first and last are both 0")
	}

	if !utf8.ValidString(policy.KeepCharacters) {
		return makeErr("keepCharacters", "must be valid UTF-8")
	}

	if utf8.RuneCountInString(policy.KeepCharacters) > maxMaskingKeepCharacters {
		return makeErr("keepCharacters", fmt.Sprintf("must not be longer than %d characters", maxMaskingKeepCharacters))
	}

	seen := make(map[string]struct{}, len(policy.Detections))
	for _, d := range policy.Detections {
		if strings.TrimSpace(d) == "" {
			return makeErr("detections", "must not contain an empty name")
		}
		if _, ok := seen[d]; ok {
			return makeErr("detections", fmt.Sprintf("'%s' is listed twice", d))
		}
		seen[d] = struct{}{}
	}

	return nil
}
