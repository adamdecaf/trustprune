// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mobileconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func parseXMLPlist(body []byte) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "", "utf-8", "utf8":
			return input, nil
		default:
			return nil, fmt.Errorf("unsupported charset %q", charset)
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("reading plist: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local != "plist" {
			return nil, fmt.Errorf("expected plist root, got <%s>", se.Name.Local)
		}
		v, err := readPlistValue(dec)
		if err != nil {
			return nil, err
		}
		d, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("plist root is not a dict")
		}
		return d, nil
	}
}

func readPlistValue(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return readPlistElement(dec, t)
		case xml.EndElement:
			return nil, fmt.Errorf("unexpected end of <%s>", t.Name.Local)
		}
	}
}

func readPlistElement(dec *xml.Decoder, se xml.StartElement) (any, error) {
	switch se.Name.Local {
	case "dict":
		return readDict(dec)
	case "array":
		return readArray(dec)
	case "string", "key":
		s, err := readCharData(dec, se.Name.Local)
		return s, err
	case "data":
		s, err := readCharData(dec, "data")
		if err != nil {
			return nil, err
		}
		s = strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
				return -1
			}
			return r
		}, s)
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("data: %w", err)
		}
		return raw, nil
	case "integer":
		s, err := readCharData(dec, "integer")
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("integer: %w", err)
		}
		return n, nil
	case "true":
		if err := skipEmpty(dec, "true"); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := skipEmpty(dec, "false"); err != nil {
			return nil, err
		}
		return false, nil
	case "real", "date":
		_, err := readCharData(dec, se.Name.Local)
		return nil, err
	default:
		return nil, fmt.Errorf("unsupported plist tag <%s>", se.Name.Local)
	}
}

func readDict(dec *xml.Decoder) (map[string]any, error) {
	out := make(map[string]any)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "key" {
				return nil, fmt.Errorf("dict expected <key>, got <%s>", t.Name.Local)
			}
			key, err := readCharData(dec, "key")
			if err != nil {
				return nil, err
			}
			val, err := readPlistValue(dec)
			if err != nil {
				return nil, err
			}
			out[key] = val
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return out, nil
			}
			return nil, fmt.Errorf("unexpected end of <%s> in dict", t.Name.Local)
		}
	}
}

func readArray(dec *xml.Decoder) ([]any, error) {
	var out []any
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			v, err := readPlistElement(dec, t)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		case xml.EndElement:
			if t.Name.Local == "array" {
				return out, nil
			}
			return nil, fmt.Errorf("unexpected end of <%s> in array", t.Name.Local)
		}
	}
}

func readCharData(dec *xml.Decoder, name string) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local == name {
				return b.String(), nil
			}
			return "", fmt.Errorf("unexpected end of <%s>", t.Name.Local)
		case xml.StartElement:
			return "", fmt.Errorf("nested <%s> in <%s>", t.Name.Local, name)
		}
	}
}

func skipEmpty(dec *xml.Decoder, name string) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == name {
				return nil
			}
			return fmt.Errorf("unexpected end of <%s>", t.Name.Local)
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return fmt.Errorf("<%s> has unexpected text", name)
			}
		case xml.StartElement:
			return fmt.Errorf("nested <%s> in <%s>", t.Name.Local, name)
		}
	}
}
