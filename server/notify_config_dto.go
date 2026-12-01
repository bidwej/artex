package server

import (
	"fmt"

	"github.com/Autumn-27/artex/notify"
)

// notifyConfigDTO is the typed API representation of the supported notification
// channel configurations. Pointer fields preserve PATCH presence semantics.
type notifyConfigDTO struct {
	Host         *string            `json:"host,omitempty"`
	Port         *int               `json:"port,omitempty"`
	From         *string            `json:"from,omitempty"`
	To           *[]string          `json:"to,omitempty"`
	Username     *string            `json:"username,omitempty"`
	Password     *string            `json:"password,omitempty"`
	TLS          *bool              `json:"tls,omitempty"`
	URL          *string            `json:"url,omitempty"`
	Method       *string            `json:"method,omitempty"`
	ContentType  *string            `json:"content_type,omitempty"`
	BodyTemplate *string            `json:"body_template,omitempty"`
	Headers      *map[string]string `json:"headers,omitempty"`
	Webhook      *string            `json:"webhook,omitempty"`
	Secret       *string            `json:"secret,omitempty"`
	BotToken     *string            `json:"bot_token,omitempty"`
	ChatID       *string            `json:"chat_id,omitempty"`
	BaseURL      *string            `json:"base_url,omitempty"`
}

func (c notifyConfigDTO) toMap(kind string) (map[string]any, error) {
	fields := map[string]any{}
	if c.Host != nil {
		fields["host"] = *c.Host
	}
	if c.Port != nil {
		fields["port"] = *c.Port
	}
	if c.From != nil {
		fields["from"] = *c.From
	}
	if c.To != nil {
		fields["to"] = *c.To
	}
	if c.Username != nil {
		fields["username"] = *c.Username
	}
	if c.Password != nil {
		fields["password"] = *c.Password
	}
	if c.TLS != nil {
		fields["tls"] = *c.TLS
	}
	if c.URL != nil {
		fields["url"] = *c.URL
	}
	if c.Method != nil {
		fields["method"] = *c.Method
	}
	if c.ContentType != nil {
		fields["content_type"] = *c.ContentType
	}
	if c.BodyTemplate != nil {
		fields["body_template"] = *c.BodyTemplate
	}
	if c.Headers != nil {
		fields["headers"] = *c.Headers
	}
	if c.Webhook != nil {
		fields["webhook"] = *c.Webhook
	}
	if c.Secret != nil {
		fields["secret"] = *c.Secret
	}
	if c.BotToken != nil {
		fields["bot_token"] = *c.BotToken
	}
	if c.ChatID != nil {
		fields["chat_id"] = *c.ChatID
	}
	if c.BaseURL != nil {
		fields["base_url"] = *c.BaseURL
	}
	allowed, ok := notifyConfigFields[kind]
	if !ok {
		return nil, fmt.Errorf("unsupported notification channel kind %q", kind)
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("config field %q is not valid for %s", key, kind)
		}
	}
	return fields, nil
}

func notifyConfigFromMap(cfg map[string]any) notifyConfigDTO {
	var out notifyConfigDTO
	setString := func(key string, target **string) {
		if value, ok := cfg[key].(string); ok {
			copy := value
			*target = &copy
		}
	}
	setString("host", &out.Host)
	setString("from", &out.From)
	setString("username", &out.Username)
	setString("password", &out.Password)
	setString("url", &out.URL)
	setString("method", &out.Method)
	setString("content_type", &out.ContentType)
	setString("body_template", &out.BodyTemplate)
	setString("webhook", &out.Webhook)
	setString("secret", &out.Secret)
	setString("bot_token", &out.BotToken)
	setString("chat_id", &out.ChatID)
	setString("base_url", &out.BaseURL)
	if value, ok := cfg["port"].(float64); ok {
		port := int(value)
		out.Port = &port
	}
	if value, ok := cfg["port"].(int); ok {
		port := value
		out.Port = &port
	}
	if value, ok := cfg["tls"].(bool); ok {
		tls := value
		out.TLS = &tls
	}
	if value, ok := cfg["to"].([]any); ok {
		recipients := make([]string, 0, len(value))
		for _, item := range value {
			if recipient, ok := item.(string); ok {
				recipients = append(recipients, recipient)
			}
		}
		out.To = &recipients
	} else if value, ok := cfg["to"].([]string); ok {
		recipients := append([]string(nil), value...)
		out.To = &recipients
	}
	if value, ok := cfg["headers"].(map[string]any); ok {
		headers := make(map[string]string, len(value))
		for key, raw := range value {
			if text, ok := raw.(string); ok {
				headers[key] = text
			}
		}
		out.Headers = &headers
	} else if value, ok := cfg["headers"].(map[string]string); ok {
		headers := make(map[string]string, len(value))
		for key, text := range value {
			headers[key] = text
		}
		out.Headers = &headers
	}
	return out
}

func notifyConfigMapForKind(kind string, config *notifyConfigDTO) (map[string]any, error) {
	if config == nil {
		return map[string]any{}, nil
	}
	return config.toMap(kind)
}

var notifyConfigFields = map[string]map[string]struct{}{
	notify.KindEmail:    keySet("host", "port", "from", "to", "username", "password", "tls"),
	notify.KindWebhook:  keySet("url", "method", "content_type", "body_template", "headers"),
	notify.KindTelegram: keySet("bot_token", "chat_id", "base_url"),
	notify.KindDingTalk: keySet("webhook", "secret"),
	notify.KindFeishu:   keySet("webhook", "secret"),
	notify.KindWeCom:    keySet("webhook"),
}

func keySet(keys ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}
