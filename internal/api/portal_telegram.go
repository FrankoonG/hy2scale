package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/internal/app"
	"golang.org/x/net/proxy"
)

type telegramManager struct {
	mu      sync.RWMutex
	root    context.Context
	server  *Server
	cancel  context.CancelFunc
	token   string
	chatID  int64
	client  *http.Client
}

type telegramEnvelope[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	Description string `json:"description"`
}

type telegramUpdate struct {
	UpdateID      int64                  `json:"update_id"`
	Message       *telegramMessage       `json:"message"`
	CallbackQuery *telegramCallbackQuery `json:"callback_query"`
}

type telegramMessage struct {
	MessageID int64        `json:"message_id"`
	Text      string       `json:"text"`
	Chat      telegramChat `json:"chat"`
}

type telegramChat struct {
	ID int64 `json:"id"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	Data    string           `json:"data"`
	Message *telegramMessage `json:"message"`
}

type telegramInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type telegramInlineMarkup struct {
	InlineKeyboard [][]telegramInlineButton `json:"inline_keyboard"`
}

func validateTelegramProxy(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("use a proxy URL such as http://host:port or socks5://host:port")
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" {
		return fmt.Errorf("supported proxy types are HTTP, HTTPS, and SOCKS5")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("proxy URL must not contain a path, query, or fragment")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return fmt.Errorf("proxy URL must include a port")
	}
	return nil
}

func telegramHTTPClient(proxyAddress string) (*http.Client, error) {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 35 * time.Second,
	}
	if proxyAddress != "" {
		u, err := url.Parse(proxyAddress)
		if err != nil {
			return nil, err
		}
		if u.Scheme == "socks5" {
			dialer, err := proxy.FromURL(u, &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
			if err != nil {
				return nil, err
			}
			transport.Proxy = nil
			transport.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
				return dialer.Dial(network, address)
			}
		} else {
			transport.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: transport, Timeout: 40 * time.Second}, nil
}

func (s *Server) startTelegramBot(ctx context.Context) {
	s.telegram = &telegramManager{root: ctx, server: s}
	s.reloadTelegramBot()
}

func (s *Server) reloadTelegramBot() {
	if s.telegram == nil {
		return
	}
	cfg := s.app.Store().Get()
	m := s.telegram
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.token = ""
	m.chatID = 0
	m.client = nil
	m.mu.Unlock()

	chatID, err := strconv.ParseInt(strings.TrimSpace(cfg.PortalTelegramChatID), 10, 64)
	if err != nil || chatID == 0 || cfg.PortalTelegramToken == "" {
		return
	}
	client, err := telegramHTTPClient(cfg.PortalTelegramProxy)
	if err != nil {
		log.Printf("[portal/telegram] invalid proxy configuration: %v", err)
		return
	}
	ctx, cancel := context.WithCancel(m.root)
	m.mu.Lock()
	m.cancel = cancel
	m.token = cfg.PortalTelegramToken
	m.chatID = chatID
	m.client = client
	m.mu.Unlock()
	go m.poll(ctx, cfg.PortalTelegramToken, chatID, client)
}

func (m *telegramManager) botCall(ctx context.Context, token, method string, client *http.Client, payload any, result any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.telegram.org/bot"+token+"/"+method, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return errors.New("Telegram API request failed")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return errors.New("could not read Telegram API response")
	}
	var envelope telegramEnvelope[json.RawMessage]
	if err := json.Unmarshal(body, &envelope); err != nil {
		return errors.New("invalid Telegram API response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !envelope.OK {
		if envelope.Description != "" {
			return fmt.Errorf("Telegram API: %s", envelope.Description)
		}
		return fmt.Errorf("Telegram API returned HTTP %d", response.StatusCode)
	}
	if result != nil {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			return errors.New("invalid Telegram API result")
		}
	}
	return nil
}

func (m *telegramManager) poll(ctx context.Context, token string, chatID int64, client *http.Client) {
	var offset int64
	for ctx.Err() == nil {
		var updates []telegramUpdate
		err := m.botCall(ctx, token, "getUpdates", client, map[string]any{
			"offset": offset, "timeout": 25, "allowed_updates": []string{"message", "callback_query"},
		}, &updates)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[portal/telegram] polling failed")
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}
		for _, update := range updates {
			if update.UpdateID >= offset {
				offset = update.UpdateID + 1
			}
			m.handleUpdate(ctx, token, chatID, client, update)
		}
	}
}

func (m *telegramManager) handleUpdate(ctx context.Context, token string, chatID int64, client *http.Client, update telegramUpdate) {
	if update.Message != nil {
		if update.Message.Chat.ID != chatID {
			return
		}
		text := strings.ToLower(strings.TrimSpace(update.Message.Text))
		if strings.HasPrefix(text, "/start") || strings.HasPrefix(text, "/orders") {
			m.sendPendingOrders(ctx, token, chatID, client)
		}
		return
	}
	callback := update.CallbackQuery
	if callback == nil || callback.Message == nil || callback.Message.Chat.ID != chatID {
		return
	}
	parts := strings.Split(callback.Data, ":")
	if len(parts) != 2 || (parts[0] != "approve" && parts[0] != "reject") {
		m.answerCallback(ctx, token, client, callback.ID, "Invalid order action.")
		return
	}
	status := "approved"
	if parts[0] == "reject" {
		status = "rejected"
	}
	err := m.server.app.ReviewPortalOrder(parts[1], status)
	if err != nil {
		m.answerCallback(ctx, token, client, callback.ID, err.Error())
		return
	}
	m.answerCallback(ctx, token, client, callback.ID, "Order "+status+".")
	_, _ = m.call(ctx, token, client, "editMessageText", map[string]any{
		"chat_id": chatID, "message_id": callback.Message.MessageID,
		"text": strings.TrimSpace(callback.Message.Text) + "\n\nStatus: " + status,
	})
}

func (m *telegramManager) call(ctx context.Context, token string, client *http.Client, method string, payload any) (json.RawMessage, error) {
	var result json.RawMessage
	if err := m.botCall(ctx, token, method, client, payload, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func (m *telegramManager) answerCallback(ctx context.Context, token string, client *http.Client, id, text string) {
	_, _ = m.call(ctx, token, client, "answerCallbackQuery", map[string]string{
		"callback_query_id": id, "text": text,
	})
}

func (m *telegramManager) sendPendingOrders(ctx context.Context, token string, chatID int64, client *http.Client) {
	orders := m.server.app.Store().Get().PortalOrders
	count := 0
	for i := len(orders) - 1; i >= 0 && count < 10; i-- {
		order := orders[i]
		if order.Status != "pending" {
			continue
		}
		m.sendOrder(ctx, token, chatID, client, order)
		count++
	}
	if count == 0 {
		_, err := m.call(ctx, token, client, "sendMessage", map[string]any{
			"chat_id": chatID, "text": "There are no pending customer orders.",
		})
		if err != nil {
			log.Printf("[portal/telegram] could not send pending-order response")
		}
	}
}

func (m *telegramManager) sendOrder(ctx context.Context, token string, chatID int64, client *http.Client, order app.PortalOrder) {
	text := fmt.Sprintf("Customer order\nUser: %s\nPackage: %s\nTraffic: %s GB\nValidity: %d days\nPrice: %s\nRequested: %s",
		order.Username, order.PackageName, strconv.FormatInt(order.TrafficBytes/(1<<30), 10),
		order.DurationDays, formatPortalPrice(order.PriceMinor, order.Currency), order.CreatedAt)
	markup := telegramInlineMarkup{InlineKeyboard: [][]telegramInlineButton{{
		{Text: "Approve", CallbackData: "approve:" + order.ID},
		{Text: "Reject", CallbackData: "reject:" + order.ID},
	}}}
	_, err := m.call(ctx, token, client, "sendMessage", map[string]any{
		"chat_id": chatID, "text": text, "reply_markup": markup,
	})
	if err != nil {
		log.Printf("[portal/telegram] could not send order notification")
	}
}

func formatPortalPrice(minor int64, currency string) string {
	if strings.EqualFold(currency, "IRR") || strings.EqualFold(currency, "IRT") {
		return currency + " " + groupPortalInteger((minor+50)/100)
	}
	return fmt.Sprintf("%s %s.%02d", currency, groupPortalInteger(minor/100), minor%100)
}

func groupPortalInteger(value int64) string {
	digits := strconv.FormatInt(value, 10)
	var grouped strings.Builder
	grouped.Grow(len(digits) + len(digits)/3)
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	return grouped.String()
}

func (m *telegramManager) notifyOrder(order app.PortalOrder) {
	m.mu.RLock()
	token, chatID, client := m.token, m.chatID, m.client
	m.mu.RUnlock()
	if token == "" || client == nil || chatID == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(m.root, 30*time.Second)
	defer cancel()
	m.sendOrder(ctx, token, chatID, client, order)
}

func (s *Server) notifyPortalOrder(order app.PortalOrder) {
	if s.telegram != nil {
		s.telegram.notifyOrder(order)
	}
}

