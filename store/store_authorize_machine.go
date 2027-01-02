package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"iosstore/core"
)

const storeAuthorizeMachinePath = "/commerce/machine/authorize"

// ErrMachineAuthorizationLimit 表示该 Apple ID 已达到 5 台电脑授权上限。
var ErrMachineAuthorizationLimit = errors.New("该 Apple ID 已达到 5 台电脑授权上限，请在 Apple 账户中取消旧设备授权后重试")

// ErrKeybagAbsent 表示苹果授权接口返回成功但未下发 keybag。
var ErrKeybagAbsent = errors.New("Apple 授权响应未返回 keybag（请先用该账号至少获取过一个 App 许可）")

// KBSyncWithPayloadGenerator 生成 212 字节 KBSync 以及对应的 52 字节会话 payload。
type KBSyncWithPayloadGenerator func(hw HardwareID, dsid uint64) ([]byte, [52]byte, error)

// AuthorizeMachineKeybag 通过纯 Go 协议调用 Apple /commerce/machine/authorize，
// 获取该账号与当前虚拟硬件绑定的 FairPlay keybag 密文及本次 52 字节 KBSync payload。
func AuthorizeMachineKeybag(
	ctx context.Context,
	stateDir string,
	hw HardwareID,
	account Account,
	machineName string,
	sapCfg core.SapConfig,
	genKBSync KBSyncWithPayloadGenerator,
) (keybag []byte, payload [52]byte, err error) {
	if err := core.CheckOp(ctx); err != nil {
		return nil, payload, err
	}
	if genKBSync == nil {
		return nil, payload, core.NewError("authorizeMachine requires a KBSync generator")
	}
	dsid, ok := ParseRustU64(account.DirectoryServicesID)
	if !ok || dsid == 0 {
		return nil, payload, core.NewError("authorizeMachine requires a valid numeric account DSID")
	}
	if strings.TrimSpace(account.PasswordToken) == "" {
		return nil, payload, NewPasswordTokenExpiredError()
	}
	machineName = strings.TrimSpace(machineName)
	if machineName == "" {
		machineName = "MacBook Pro"
	}

	host := "buy.itunes.apple.com"
	if account.Pod != "" {
		if !core.AllDigits(account.Pod) {
			return nil, payload, core.NewError("invalid Store pod identifier")
		}
		host = "p" + account.Pod + "-buy.itunes.apple.com"
	}
	u, err := core.ParseURL("https://" + host + storeAuthorizeMachinePath)
	if err != nil {
		return nil, payload, core.ToError(err).Context("invalid authorizeMachine URL")
	}
	guidText := GuidFor(hw)
	u.AppendQueryPair("guid", guidText)

	kbBlob, kbPayload, err := genKBSync(hw, dsid)
	if err != nil {
		return nil, payload, core.ToError(err).Context("generate KBSync for authorizeMachine")
	}
	defer core.SecureZero(kbBlob)

	params := core.JSONObjectValue(
		core.JSONMember{Key: "guid", Value: core.JSONStringValue(guidText)},
		core.JSONMember{Key: "kbsync", Value: core.JSONStringValue(base64.StdEncoding.EncodeToString(kbBlob))},
		core.JSONMember{Key: "machineName", Value: core.JSONStringValue(machineName)},
		core.JSONMember{Key: "needDiv", Value: core.JSONStringValue("1")},
		core.JSONMember{Key: "ownerDsid", Value: core.JSONIntValue(int64(dsid))},
		core.JSONMember{Key: "reason", Value: core.JSONStringValue("refetchApps")},
		core.JSONMember{Key: "xToken", Value: core.JSONStringValue(account.PasswordToken)},
	)
	body, err := EncodeStorePlist(params)
	if err != nil {
		clear(kbPayload[:])
		return nil, payload, core.ToError(err).Context("encode authorizeMachine plist")
	}
	defer core.SecureZero(body)

	var headers core.Headers
	headers.Set("Content-Type", "application/x-apple-plist")
	for _, kv := range [][2]string{
		{"iCloud-DSID", account.DirectoryServicesID},
		{"X-Dsid", account.DirectoryServicesID},
		{"X-FM-Dsid", account.DirectoryServicesID},
		{"X-Apple-Store-Front", account.StoreFront},
		{"X-Token", account.PasswordToken},
	} {
		if kv[1] == "" {
			continue
		}
		if err := putValidHeader(&headers, kv[0], kv[1]); err != nil {
			clear(kbPayload[:])
			return nil, payload, err
		}
	}
	headers.Set("User-Agent", PurchaseUserAgent)
	headers.Set("Accept-Encoding", "br, gzip, deflate")
	headers.Set("Accept-Language", "en")
	headers.Set("X-Apple-TZ", "0")
	headers.Set("Content-Length", strconv.Itoa(len(body)))

	// 尝试附带 SAP 签名（若配置有效）
	if sapCfg.SetupURL != nil {
		if sig, serr := WithSapSigner(sapCfg, hw, "open SAP for authorizeMachine", "close SAP", func(sign ActionSigner) ([]byte, error) {
			return sign(body)
		}); serr == nil && len(sig) > 0 {
			headers.Set("X-Apple-ActionSignature", base64.StdEncoding.EncodeToString(sig))
		}
	}

	req := Request{
		Method:      "POST",
		URL:         u,
		Headers:     headers,
		Body:        body,
		HasBody:     true,
		NoRedirects: true,
		Timeout:     DefaultAuthenticationTimeout,
		HasTimeout:  true,
	}

	transport := NewTransportWithCookies(stateDir)
	resp, err := SendStoreRequestWithAMD(stateDir, stateDir != "", hw, transport.SendStore, req, nil)
	if err != nil {
		clear(kbPayload[:])
		return nil, payload, core.ToError(err).Context("send authorizeMachine request")
	}

	pl, err := resp.Plist(false)
	if err != nil {
		clear(kbPayload[:])
		return nil, payload, core.Errorf("authorizeMachine returned HTTP %d non-plist response: %v", resp.Status, err)
	}
	if _, err := PlistMap(pl); err != nil {
		clear(kbPayload[:])
		return nil, payload, err
	}

	failureType, _ := PlistStringField(pl, "failureType")
	customerMessage, _ := PlistStringField(pl, "customerMessage")
	dialogMsg := customerMessage
	if dialogVal, ok := plistGet(pl, "dialog"); ok && dialogVal.Type() == core.PlistDictType {
		if m, _ := PlistStringField(dialogVal, "message"); m != "" {
			dialogMsg += " " + m
		}
		if e, _ := PlistStringField(dialogVal, "explanation"); e != "" {
			dialogMsg += " " + e
		}
	}

	lowerMsg := strings.ToLower(dialogMsg)
	if strings.Contains(lowerMsg, "5 computers") ||
		strings.Contains(lowerMsg, "authorized 5") ||
		strings.Contains(lowerMsg, "deauthorize") ||
		strings.Contains(lowerMsg, "authorization limit") {
		clear(kbPayload[:])
		return nil, payload, ErrMachineAuthorizationLimit
	}

	switch failureType {
	case "1008", "2034", "2042", "5002":
		clear(kbPayload[:])
		return nil, payload, NewPasswordTokenExpiredError()
	}
	if failureType != "" || resp.Status != 200 {
		clear(kbPayload[:])
		reason := strings.TrimSpace(customerMessage)
		if reason == "" {
			reason = fmt.Sprintf("HTTP %d failureType=%s", resp.Status, failureType)
		}
		return nil, payload, core.Errorf("authorizeMachine failed: %s", reason)
	}

	kbVal, ok := plistGet(pl, "keybag")
	if !ok {
		clear(kbPayload[:])
		return nil, payload, ErrKeybagAbsent
	}
	kbBytes, ok := kbVal.AsData()
	if !ok || len(kbBytes) == 0 {
		clear(kbPayload[:])
		return nil, payload, ErrKeybagAbsent
	}
	outKB := append([]byte(nil), kbBytes...)
	return outKB, kbPayload, nil
}
