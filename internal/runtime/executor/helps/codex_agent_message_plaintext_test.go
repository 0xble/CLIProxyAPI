package helps

import (
	"testing"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
)

func testOpenAICiphertext() string {
	payload := make([]byte, 1+8+16+16+32)
	payload[0] = 0x80
	for i := 9; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(payload)
}

func TestNormalizeCodexPlaintextAgentMessageContentDoc(t *testing.T) {
	ciphertext := testOpenAICiphertext()
	doc := ojson.NewDocString(`{"input":[
		{"type":"agent_message","id":"amsg_plain","content":[
			{"type":"input_text","text":"Message Type: NEW_TASK\n"},
			{"type":"encrypted_content","encrypted_content":"Independent READ-ONLY audit."}
		]},
		{"type":"agent_message","id":"amsg_cipher","content":[
			{"type":"encrypted_content","encrypted_content":"` + ciphertext + `"}
		]},
		{"type":"message","role":"user","content":[
			{"type":"encrypted_content","encrypted_content":"not an agent message"}
		]}
	]}`)

	if !NormalizeCodexPlaintextAgentMessageContentDoc(doc) {
		t.Fatal("plain text agent message part was not reported as changed")
	}
	plain := doc.Get("input.0.content.1")
	if plain.Get("type").String() != "input_text" || plain.Get("text").String() != "Independent READ-ONLY audit." || plain.Get("encrypted_content").Exists() {
		t.Fatalf("plain text part = %s, want input_text carrying the message", plain.Raw)
	}
	if doc.Get("input.0.type").String() != "agent_message" || doc.Get("input.0.id").String() != "amsg_plain" {
		t.Fatalf("agent message envelope changed: %s", doc.Get("input.0").Raw)
	}
	cipher := doc.Get("input.1.content.0")
	if cipher.Get("type").String() != "encrypted_content" || cipher.Get("encrypted_content").String() != ciphertext {
		t.Fatalf("OpenAI ciphertext part changed: %s", cipher.Raw)
	}
	if doc.Get("input.2.content.0.type").String() != "encrypted_content" {
		t.Fatalf("non-agent message changed: %s", doc.Get("input.2").Raw)
	}

	again := ojson.NewDocString(doc.String())
	if NormalizeCodexPlaintextAgentMessageContentDoc(again) {
		t.Fatal("second pass reported a change")
	}
}

func TestNormalizeCodexPlaintextAgentMessageContentDocWithItemsReusesItems(t *testing.T) {
	doc := ojson.NewDocString(`{"input":[
		{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
		{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"plain child task"}]}
	]}`)
	items := doc.Get("input").Array()
	if !NormalizeCodexPlaintextAgentMessageContentDocWithItems(doc, items) {
		t.Fatal("plain text agent message part was not reported as changed")
	}
	part := doc.Get("input.1.content.0")
	if part.Get("type").String() != "input_text" || part.Get("text").String() != "plain child task" || part.Get("encrypted_content").Exists() {
		t.Fatalf("part = %s, want input_text carrying the message", part.Raw)
	}
	if NormalizeCodexPlaintextAgentMessageContentDocWithItems(doc, doc.Get("input").Array()) {
		t.Fatal("second pass reported a change")
	}
}

func TestNormalizeCodexPlaintextAgentMessageContentDocEscapedType(t *testing.T) {
	doc := ojson.NewDocString(`{"input":[
		{"type":"agent_\u006dessage","content":[{"type":"encrypted_content","encrypted_content":"plain child task"}]}
	]}`)
	if !NormalizeCodexPlaintextAgentMessageContentDoc(doc) {
		t.Fatal("escaped agent_message type was skipped")
	}
	if got := doc.Get("input.0.content.0.type").String(); got != "input_text" {
		t.Fatalf("part type = %q, want input_text", got)
	}
}
