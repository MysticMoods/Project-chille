"""Pretrained MiniLM + 18-dim DOM Structural Fusion Classifier for Stage 2."""

from __future__ import annotations

import os
from pathlib import Path

# Keep HuggingFace cache strictly inside /mnt/Projects/Project-chille/.cache/
_PROJECT_ROOT = Path(__file__).resolve().parents[4]
os.environ.setdefault("HF_HOME", str(_PROJECT_ROOT / ".cache" / "huggingface"))
os.environ.setdefault("TORCH_HOME", str(_PROJECT_ROOT / ".cache" / "torch"))

import torch
import torch.nn as nn
from transformers import AutoConfig, AutoModel

from .constants import BASE_MODEL_NAME, MAX_SEQ_LEN, NUM_DOM_FEATURES, PAGE_CLASSES


class HybridPageClassifier(nn.Module):
    """Fuses pretrained MiniLM-L6 text representation with 18 DOM/URL structural features."""

    def __init__(
        self,
        model_name: str = BASE_MODEL_NAME,
        num_dom_features: int = NUM_DOM_FEATURES,
        num_classes: int = len(PAGE_CLASSES),
        dropout: float = 0.2,
        from_pretrained: bool = True,
    ) -> None:
        super().__init__()
        if from_pretrained:
            self.backbone = AutoModel.from_pretrained(model_name)
        else:
            cfg = AutoConfig.from_pretrained(model_name)
            self.backbone = AutoModel.from_config(cfg)

        hidden_size = int(self.backbone.config.hidden_size)  # 384 for MiniLM-L6

        # Structural DOM + URL encoder
        self.dom_mlp = nn.Sequential(
            nn.LayerNorm(num_dom_features),
            nn.Linear(num_dom_features, 64),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(64, 64),
            nn.GELU(),
        )

        # Gated fusion classifier head
        fused_dim = hidden_size + 64
        self.classifier = nn.Sequential(
            nn.LayerNorm(fused_dim),
            nn.Dropout(dropout),
            nn.Linear(fused_dim, 160),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(160, num_classes),
        )

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        dom_features: torch.Tensor,
    ) -> torch.Tensor:
        out = self.backbone(input_ids=input_ids, attention_mask=attention_mask)
        token_emb = out.last_hidden_state  # [B, L, H]

        # Attention-masked mean pooling (matches MiniLM sentence embedding training)
        mask_f = attention_mask.unsqueeze(-1).to(token_emb.dtype)  # [B, L, 1]
        summed = torch.sum(token_emb * mask_f, dim=1)
        counts = torch.clamp(mask_f.sum(dim=1), min=1e-6)
        text_emb = summed / counts  # [B, H]

        dom_emb = self.dom_mlp(dom_features)  # [B, 64]
        return self.classifier(torch.cat([text_emb, dom_emb], dim=1))


class TemperatureScaledPageOnnx(nn.Module):
    """ONNX wrapper applying calibrated temperature scaling + softmax probabilities."""

    def __init__(self, base_model: HybridPageClassifier, temperature: float = 1.0) -> None:
        super().__init__()
        self.base_model = base_model
        self.register_buffer("temperature", torch.tensor(float(temperature), dtype=torch.float32))

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        dom_features: torch.Tensor,
    ) -> torch.Tensor:
        logits = self.base_model(input_ids, attention_mask, dom_features)
        return torch.softmax(logits / self.temperature, dim=1)


def dummy_page_inputs(batch_size: int = 1) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
    """Create dummy ONNX export tensors."""
    return (
        torch.ones((batch_size, MAX_SEQ_LEN), dtype=torch.long),
        torch.ones((batch_size, MAX_SEQ_LEN), dtype=torch.long),
        torch.zeros((batch_size, NUM_DOM_FEATURES), dtype=torch.float32),
    )
