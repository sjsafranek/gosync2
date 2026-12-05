package main

import (
	"encoding/json"
)

type message interface {
	Type() string
	Get(string) interface{}
	Set(string, interface{})
}

type Message struct {
	TypeName string                 `json:"type"`
	Data     map[string]interface{} `json:"data"`
}

func (self Message) Type() string {
	return self.TypeName
}

func (self Message) Get(key string) interface{} {
	if val, ok := self.Data[key]; ok {
		return val
	}
	return nil
}

func (self Message) Set(key string, value interface{}) {
	self.Data[key] = value
}

func newMessage(typeName string) message {
	return Message{TypeName: typeName}
}

func MarshalJSONFromMessage(msg message) ([]byte, error) {
	return json.Marshal(msg)
}

func UnmarshalJSONToMessage(rawJson []byte) (message, error) {
	var msg Message

	// Unmarshal by passing a pointer to the anonymous struct
	if err := json.Unmarshal(rawJson, &msg); err != nil {
		return nil, err
	}

	return msg, nil
}
