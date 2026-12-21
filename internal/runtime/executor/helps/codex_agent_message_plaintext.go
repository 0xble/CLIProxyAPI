package helps

import (
	"strconv"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/signature"
)

// NormalizeCodexPlaintextAgentMessageContentDoc turns multi-agent v2 agent_message
// encrypted_content parts that hold no OpenAI ciphertext into input_text parts.
//
// The Codex client relays a parent agent's message to a child as an encrypted_content
// part. When the parent ran on a model that does not encrypt (Claude, DeepSeek, or any
// other upstream behind this proxy), the part carries plain text, and OpenAI rejects
// the whole request with "encrypted content ... could not be decrypted or parsed".
// Real OpenAI ciphertext is left untouched, so OpenAI-to-OpenAI delegation keeps its
// native form.
func NormalizeCodexPlaintextAgentMessageContentDoc(doc *ojson.Doc) bool {
	return NormalizeCodexPlaintextAgentMessageContentDocWithItems(doc, nil)
}

// NormalizeCodexPlaintextAgentMessageContentDocWithItems behaves like
// NormalizeCodexPlaintextAgentMessageContentDoc while reusing inputItems, so a
// large request's input array is not materialized a second time. A nil
// inputItems reads the array from doc.
func NormalizeCodexPlaintextAgentMessageContentDocWithItems(doc *ojson.Doc, inputItems []ojson.Result) bool {
	if doc == nil {
		return false
	}
	items := inputItems
	if items == nil {
		input := doc.Get("input")
		if !input.IsArray() {
			return false
		}
		// Avoid materializing every input item for the common case. Raw is a view
		// into the document, so this probe does not duplicate large request bodies.
		// A \u escape can spell agent_message without the literal token, so any
		// escape falls through to the full scan.
		if !strings.Contains(input.Raw, `"agent_message"`) && !strings.Contains(input.Raw, `\u`) {
			return false
		}
		items = input.Array()
	}
	changed := false
	for itemIndex, item := range items {
		if strings.TrimSpace(item.Get("type").String()) != "agent_message" {
			continue
		}
		content := item.Get("content")
		if !content.IsArray() {
			continue
		}
		for partIndex, part := range content.Array() {
			if strings.TrimSpace(part.Get("type").String()) != "encrypted_content" {
				continue
			}
			value := part.Get("encrypted_content")
			if value.Type != ojson.String || signature.IsValidGPTReasoningSignature(value.String()) {
				continue
			}
			partPath := "input." + strconv.Itoa(itemIndex) + ".content." + strconv.Itoa(partIndex)
			if doc.Set(partPath+".type", "input_text") != nil ||
				doc.Set(partPath+".text", value.String()) != nil ||
				doc.Delete(partPath+".encrypted_content") != nil {
				return changed
			}
			changed = true
		}
	}
	return changed
}
