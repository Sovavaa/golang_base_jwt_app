package service

import (
	"MedTest/internal/config"
	"MedTest/internal/models"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
)

type WebhookService struct {
	config *config.Config
}

func NewWebhookService(config *config.Config) *WebhookService {
	return &WebhookService{config: config}
}

func (w *WebhookService) SendWebhook(payload *models.WebhookPayload) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal webhook payload: %w", err)
	}

	resp, err := http.Post(w.config.WebhookURL, "application/json", bytes.NewBuffer(data))
	if err != nil {
		return fmt.Errorf("failed to send webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && http.StatusNoContent != resp.StatusCode && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("webhook returned non-200 status: %d", resp.StatusCode)
	}

	return nil
}
