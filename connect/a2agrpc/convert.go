package a2agrpc

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

// TaskStateToProto converts an [a2a.TaskState] into its [a2av1.TaskState] value.
func TaskStateToProto(s a2a.TaskState) a2av1.TaskState {
	switch s {
	case a2a.TaskStateSubmitted:
		return a2av1.TaskState_TASK_STATE_SUBMITTED
	case a2a.TaskStateWorking:
		return a2av1.TaskState_TASK_STATE_WORKING
	case a2a.TaskStateInputRequired:
		return a2av1.TaskState_TASK_STATE_INPUT_REQUIRED
	case a2a.TaskStateCompleted:
		return a2av1.TaskState_TASK_STATE_COMPLETED
	case a2a.TaskStateCanceled:
		return a2av1.TaskState_TASK_STATE_CANCELED
	case a2a.TaskStateFailed:
		return a2av1.TaskState_TASK_STATE_FAILED
	case a2a.TaskStateRejected:
		return a2av1.TaskState_TASK_STATE_REJECTED
	default:
		return a2av1.TaskState_TASK_STATE_UNSPECIFIED
	}
}

// ProtoToTaskState converts an [a2av1.TaskState] into its [a2a.TaskState] value.
func ProtoToTaskState(s a2av1.TaskState) a2a.TaskState {
	switch s {
	case a2av1.TaskState_TASK_STATE_SUBMITTED:
		return a2a.TaskStateSubmitted
	case a2av1.TaskState_TASK_STATE_WORKING:
		return a2a.TaskStateWorking
	case a2av1.TaskState_TASK_STATE_INPUT_REQUIRED:
		return a2a.TaskStateInputRequired
	case a2av1.TaskState_TASK_STATE_COMPLETED:
		return a2a.TaskStateCompleted
	case a2av1.TaskState_TASK_STATE_CANCELED:
		return a2a.TaskStateCanceled
	case a2av1.TaskState_TASK_STATE_FAILED:
		return a2a.TaskStateFailed
	case a2av1.TaskState_TASK_STATE_REJECTED:
		return a2a.TaskStateRejected
	default:
		return a2a.TaskStateUnknown
	}
}

// RoleToProto converts an A2A role string into its [a2av1.Role] value.
func RoleToProto(role string) a2av1.Role {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case a2a.RoleUser:
		return a2av1.Role_ROLE_USER
	case a2a.RoleAgent:
		return a2av1.Role_ROLE_AGENT
	default:
		return a2av1.Role_ROLE_UNSPECIFIED
	}
}

// ProtoToRole converts an [a2av1.Role] into its canonical A2A role string.
func ProtoToRole(role a2av1.Role) string {
	switch role {
	case a2av1.Role_ROLE_USER:
		return a2a.RoleUser
	case a2av1.Role_ROLE_AGENT:
		return a2a.RoleAgent
	default:
		return ""
	}
}

// PartToProto converts an [a2a.Part] into an [*a2av1.Part], preserving exact
// JSON bytes in [a2av1.Part.RawJson] (field 100) while also populating the
// standard A2A v1.0 [a2av1.Part_Data] ([structpb.Value]) for interoperability
// with Struct/Value-only A2A gRPC peers.
//
// If a data entry cannot be represented inside a [structpb.Struct] (for example,
// when a value fails Struct conversion), the entry is skipped in Data while its
// exact raw JSON bytes remain intact in RawJson.
func PartToProto(p a2a.Part) *a2av1.Part {
	out := &a2av1.Part{
		Metadata: mapToStruct(p.Metadata),
	}

	kind, err := p.EffectiveKind()
	if (err == nil && kind == a2a.PartKindData) || len(p.Data) > 0 {
		out.MediaType = "application/json"
		if len(p.Data) > 0 {
			out.RawJson = make(map[string][]byte, len(p.Data))
			fields := make(map[string]*structpb.Value, len(p.Data))
			for k, raw := range p.Data {
				trimmed := bytes.TrimSpace(raw)
				if len(trimmed) == 0 {
					continue
				}
				out.RawJson[k] = bytes.Clone(trimmed)
				var val structpb.Value
				if uErr := protojson.Unmarshal(trimmed, &val); uErr == nil {
					fields[k] = &val
				}
			}
			if len(fields) > 0 {
				out.Content = &a2av1.Part_Data{
					Data: structpb.NewStructValue(&structpb.Struct{Fields: fields}),
				}
			}
		}
		return out
	}

	if p.Text != "" || (err == nil && kind == a2a.PartKindText) {
		out.Content = &a2av1.Part_Text{Text: p.Text}
	}
	return out
}

// ProtoToPart converts an [*a2av1.Part] into an [a2a.Part].
//
// For data entries, valid bytes in [a2av1.Part.RawJson] are always preferred to
// preserve AP2 JCS wire-byte fidelity and exact int64 precision. When a key is
// absent from RawJson, it falls back to marshaling the corresponding entry from
// [a2av1.Part.GetData] for external A2A v1.0 gRPC clients that populate only
// [structpb.Value].
//
// Fails closed with [a2a.ErrInvalidDataPart] on empty/whitespace-only RawJson
// entries, invalid JSON, duplicate JSON object keys, or conflicting dual
// representations between RawJson and Data.
func ProtoToPart(p *a2av1.Part) (a2a.Part, error) {
	if p == nil {
		return a2a.Part{}, nil
	}
	out := a2a.Part{
		Metadata: structToMap(p.GetMetadata()),
	}

	rawMap := p.GetRawJson()
	var structFields map[string]*structpb.Value
	hasDataContent := false
	if dv := p.GetData(); dv != nil {
		hasDataContent = true
		if st := dv.GetStructValue(); st != nil {
			structFields = st.GetFields()
		} else {
			return a2a.Part{}, fmt.Errorf("%w: data part value must be a JSON object", a2a.ErrInvalidDataPart)
		}
	}

	if hasDataContent || len(rawMap) > 0 {
		out.Kind = a2a.PartKindData
		if len(rawMap) > 0 || len(structFields) > 0 {
			out.Data = make(map[string]json.RawMessage, len(rawMap)+len(structFields))
			for k, raw := range rawMap {
				trimmed := bytes.TrimSpace(raw)
				if len(trimmed) == 0 {
					return a2a.Part{}, fmt.Errorf("%w: empty raw_json for key %q", a2a.ErrInvalidDataPart, k)
				}
				var probe any
				if err := jsonv2.Unmarshal(trimmed, &probe, jsontext.AllowDuplicateNames(false)); err != nil {
					return a2a.Part{}, fmt.Errorf("%w: invalid raw_json for key %q: %w", a2a.ErrInvalidDataPart, k, err)
				}
				if structVal, hasStruct := structFields[k]; hasStruct && structVal != nil {
					var expected structpb.Value
					if uErr := protojson.Unmarshal(trimmed, &expected); uErr == nil {
						if !proto.Equal(&expected, structVal) {
							return a2a.Part{}, fmt.Errorf("%w: conflicting data and raw_json representations for key %q", a2a.ErrInvalidDataPart, k)
						}
					}
				}
				out.Data[k] = bytes.Clone(trimmed)
			}
			for k, v := range structFields {
				if _, hasRaw := out.Data[k]; hasRaw {
					continue
				}
				if v == nil {
					out.Data[k] = json.RawMessage("null")
					continue
				}
				b, err := protojson.Marshal(v)
				if err != nil {
					b, err = v.MarshalJSON()
					if err != nil {
						return a2a.Part{}, fmt.Errorf("%w: marshaling Struct field %q: %w", a2a.ErrInvalidDataPart, k, err)
					}
				}
				out.Data[k] = bytes.Clone(b)
			}
		}
		return out, nil
	}

	if txt := p.GetText(); txt != "" {
		out.Kind = a2a.PartKindText
		out.Text = txt
	}
	return out, nil
}

// MessageToProto converts an [a2a.Message] into an [*a2av1.Message].
func MessageToProto(m a2a.Message) *a2av1.Message {
	out := &a2av1.Message{
		MessageId: m.MessageID,
		ContextId: m.ContextID,
		TaskId:    m.TaskID,
		Role:      RoleToProto(m.Role),
		Metadata:  mapToStruct(m.Metadata),
	}
	if len(m.Parts) > 0 {
		out.Parts = make([]*a2av1.Part, len(m.Parts))
		for i, p := range m.Parts {
			out.Parts[i] = PartToProto(p)
		}
	}
	return out
}

// ProtoToMessage converts an [*a2av1.Message] into an [a2a.Message].
func ProtoToMessage(m *a2av1.Message) (a2a.Message, error) {
	if m == nil {
		return a2a.Message{}, nil
	}
	out := a2a.Message{
		Kind:      a2a.EntityKindMessage,
		MessageID: m.GetMessageId(),
		ContextID: m.GetContextId(),
		TaskID:    m.GetTaskId(),
		Role:      ProtoToRole(m.GetRole()),
		Metadata:  structToMap(m.GetMetadata()),
	}
	if parts := m.GetParts(); len(parts) > 0 {
		out.Parts = make([]a2a.Part, len(parts))
		for i, p := range parts {
			conv, err := ProtoToPart(p)
			if err != nil {
				return a2a.Message{}, err
			}
			out.Parts[i] = conv
		}
	}
	return out, nil
}

// TaskStatusToProto converts an [a2a.TaskStatus] into an [*a2av1.TaskStatus].
func TaskStatusToProto(s a2a.TaskStatus) *a2av1.TaskStatus {
	out := &a2av1.TaskStatus{
		State: TaskStateToProto(s.State),
	}
	if ts := strings.TrimSpace(s.Timestamp); ts != "" {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			out.Timestamp = timestamppb.New(t.UTC())
		}
	}
	if s.Message != nil {
		out.Message = MessageToProto(*s.Message)
	}
	return out
}

// ProtoToTaskStatus converts an [*a2av1.TaskStatus] into an [a2a.TaskStatus].
func ProtoToTaskStatus(s *a2av1.TaskStatus) (a2a.TaskStatus, error) {
	if s == nil {
		return a2a.TaskStatus{State: a2a.TaskStateUnknown}, nil
	}
	out := a2a.TaskStatus{
		State: ProtoToTaskState(s.GetState()),
	}
	if ts := s.GetTimestamp(); ts != nil && ts.IsValid() {
		out.Timestamp = ts.AsTime().UTC().Format(time.RFC3339Nano)
	}
	if s.GetMessage() != nil {
		msg, err := ProtoToMessage(s.GetMessage())
		if err != nil {
			return a2a.TaskStatus{}, err
		}
		out.Message = &msg
	}
	return out, nil
}

// ArtifactToProto converts an [a2a.Artifact] into an [*a2av1.Artifact].
func ArtifactToProto(a a2a.Artifact) *a2av1.Artifact {
	out := &a2av1.Artifact{
		ArtifactId:  a.ArtifactID,
		Name:        a.Name,
		Description: a.Description,
		Metadata:    mapToStruct(a.Metadata),
	}
	if len(a.Parts) > 0 {
		out.Parts = make([]*a2av1.Part, len(a.Parts))
		for i, p := range a.Parts {
			out.Parts[i] = PartToProto(p)
		}
	}
	return out
}

// ProtoToArtifact converts an [*a2av1.Artifact] into an [a2a.Artifact].
func ProtoToArtifact(a *a2av1.Artifact) (a2a.Artifact, error) {
	if a == nil {
		return a2a.Artifact{}, nil
	}
	out := a2a.Artifact{
		ArtifactID:  a.GetArtifactId(),
		Name:        a.GetName(),
		Description: a.GetDescription(),
		Metadata:    structToMap(a.GetMetadata()),
	}
	if parts := a.GetParts(); len(parts) > 0 {
		out.Parts = make([]a2a.Part, len(parts))
		for i, p := range parts {
			conv, err := ProtoToPart(p)
			if err != nil {
				return a2a.Artifact{}, err
			}
			out.Parts[i] = conv
		}
	}
	return out, nil
}

// TaskToProto converts an [*a2a.Task] into an [*a2av1.Task].
func TaskToProto(t *a2a.Task) *a2av1.Task {
	if t == nil {
		return nil
	}
	out := &a2av1.Task{
		Id:        t.ID,
		ContextId: t.ContextID,
		Status:    TaskStatusToProto(t.Status),
		Metadata:  mapToStruct(t.Metadata),
	}
	if len(t.Artifacts) > 0 {
		out.Artifacts = make([]*a2av1.Artifact, len(t.Artifacts))
		for i, art := range t.Artifacts {
			out.Artifacts[i] = ArtifactToProto(art)
		}
	}
	if len(t.History) > 0 {
		out.History = make([]*a2av1.Message, len(t.History))
		for i, msg := range t.History {
			out.History[i] = MessageToProto(msg)
		}
	}
	return out
}

// ProtoToTask converts an [*a2av1.Task] into an [*a2a.Task].
func ProtoToTask(t *a2av1.Task) (*a2a.Task, error) {
	if t == nil {
		return nil, nil
	}
	status, err := ProtoToTaskStatus(t.GetStatus())
	if err != nil {
		return nil, err
	}
	out := &a2a.Task{
		Kind:      a2a.EntityKindTask,
		ID:        t.GetId(),
		ContextID: t.GetContextId(),
		Status:    status,
		Metadata:  structToMap(t.GetMetadata()),
	}
	if arts := t.GetArtifacts(); len(arts) > 0 {
		out.Artifacts = make([]a2a.Artifact, len(arts))
		for i, art := range arts {
			conv, err := ProtoToArtifact(art)
			if err != nil {
				return nil, err
			}
			out.Artifacts[i] = conv
		}
	}
	if hist := t.GetHistory(); len(hist) > 0 {
		out.History = make([]a2a.Message, len(hist))
		for i, msg := range hist {
			conv, err := ProtoToMessage(msg)
			if err != nil {
				return nil, err
			}
			out.History[i] = conv
		}
	}
	return out, nil
}

// SendMessageParamsToProto converts [a2a.SendMessageParams] into an [*a2av1.SendMessageRequest].
func SendMessageParamsToProto(params a2a.SendMessageParams) *a2av1.SendMessageRequest {
	msg := MessageToProto(params.Message)
	if params.ID != "" && msg.TaskId == "" {
		msg.TaskId = params.ID
	}
	return &a2av1.SendMessageRequest{
		Message:  msg,
		Metadata: mapToStruct(params.Metadata),
	}
}

// ProtoToSendMessageParams converts an [*a2av1.SendMessageRequest] into [a2a.SendMessageParams].
func ProtoToSendMessageParams(req *a2av1.SendMessageRequest) (a2a.SendMessageParams, error) {
	if req == nil {
		return a2a.SendMessageParams{}, nil
	}
	msg, err := ProtoToMessage(req.GetMessage())
	if err != nil {
		return a2a.SendMessageParams{}, err
	}
	return a2a.SendMessageParams{
		ID:       msg.TaskID,
		Message:  msg,
		Metadata: structToMap(req.GetMetadata()),
	}, nil
}

// AgentCardToProto converts an [*a2a.AgentCard] into an [*a2av1.AgentCard].
func AgentCardToProto(card *a2a.AgentCard) *a2av1.AgentCard {
	if card == nil {
		return nil
	}
	streaming := card.Capabilities.Streaming
	pushNotifs := card.Capabilities.PushNotifications
	out := &a2av1.AgentCard{
		Name:               card.Name,
		Description:        card.Description,
		Version:            card.Version,
		DefaultInputModes:  append([]string(nil), card.DefaultInputModes...),
		DefaultOutputModes: append([]string(nil), card.DefaultOutputModes...),
		Capabilities: &a2av1.AgentCapabilities{
			Streaming:         &streaming,
			PushNotifications: &pushNotifs,
		},
	}
	if card.DocumentationURL != "" {
		docURL := card.DocumentationURL
		out.DocumentationUrl = &docURL
	}
	if card.Provider != nil {
		out.Provider = &a2av1.AgentProvider{
			Organization: card.Provider.Organization,
			Url:          card.Provider.URL,
		}
	}
	for _, iface := range card.SupportedInterfaces {
		out.SupportedInterfaces = append(out.SupportedInterfaces, &a2av1.AgentInterface{
			Url:             iface.URL,
			ProtocolBinding: iface.ProtocolBinding,
			ProtocolVersion: iface.ProtocolVersion,
		})
	}
	for _, ext := range card.AllExtensions() {
		out.Capabilities.Extensions = append(out.Capabilities.Extensions, &a2av1.AgentExtension{
			Uri:         ext.URI,
			Description: ext.Description,
			Required:    ext.Required,
			Params:      mapToStruct(ext.Params),
		})
	}
	for _, sk := range card.Skills {
		out.Skills = append(out.Skills, &a2av1.AgentSkill{
			Id:          sk.ID,
			Name:        sk.Name,
			Description: sk.Description,
			Tags:        append([]string(nil), sk.Tags...),
			Examples:    append([]string(nil), sk.Examples...),
			InputModes:  append([]string(nil), sk.InputModes...),
			OutputModes: append([]string(nil), sk.OutputModes...),
		})
	}
	return out
}

func mapToStruct(m map[string]any) *structpb.Struct {
	if len(m) == 0 {
		return nil
	}
	fields := make(map[string]*structpb.Value, len(m))
	for k, v := range m {
		if k == "" {
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		var val structpb.Value
		if err := protojson.Unmarshal(b, &val); err != nil {
			continue
		}
		fields[k] = &val
	}
	if len(fields) == 0 {
		return nil
	}
	return &structpb.Struct{Fields: fields}
}

func structToMap(st *structpb.Struct) map[string]any {
	if st == nil || len(st.GetFields()) == 0 {
		return nil
	}
	b, err := protojson.Marshal(st)
	if err != nil {
		return st.AsMap()
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return st.AsMap()
	}
	return out
}
