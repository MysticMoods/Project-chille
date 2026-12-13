"""Hybrid Multi-Scale Char-CNN + Attention + Structural MLP URL Triage Model."""

from __future__ import annotations

import torch
import torch.nn as nn

from .constants import CLASSES, MAX_URL_LEN, NUM_STRUCTURAL_FEATURES, VOCAB_SIZE


class HybridUrlClassifier(nn.Module):
    """Lightweight neural + structural URL classifier designed for <5ms ONNX CPU inference."""

    def __init__(
        self,
        vocab_size: int = VOCAB_SIZE,
        embed_dim: int = 40,
        branch_channels: int = 64,
        seq_channels: int = 128,
        num_structural: int = NUM_STRUCTURAL_FEATURES,
        num_classes: int = len(CLASSES),
        dropout: float = 0.2,
    ) -> None:
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)

        # Multi-scale character motif extractors (3-grams, 5-grams, 7-grams)
        self.conv_k3 = nn.Sequential(
            nn.Conv1d(embed_dim, branch_channels, kernel_size=3, padding=1),
            nn.BatchNorm1d(branch_channels),
            nn.GELU(),
        )
        self.conv_k5 = nn.Sequential(
            nn.Conv1d(embed_dim, branch_channels, kernel_size=5, padding=2),
            nn.BatchNorm1d(branch_channels),
            nn.GELU(),
        )
        self.conv_k7 = nn.Sequential(
            nn.Conv1d(embed_dim, branch_channels, kernel_size=7, padding=3),
            nn.BatchNorm1d(branch_channels),
            nn.GELU(),
        )

        merged_ch = branch_channels * 3
        self.seq_mix = nn.Sequential(
            nn.Conv1d(merged_ch, seq_channels, kernel_size=3, padding=1),
            nn.BatchNorm1d(seq_channels),
            nn.GELU(),
        )

        # Gated attention pooling over sequence positions (highlights suspicious substrings)
        self.attn_proj = nn.Sequential(
            nn.Linear(seq_channels, 48),
            nn.Tanh(),
            nn.Linear(48, 1),
        )

        # Structural feature MLP
        self.struct_mlp = nn.Sequential(
            nn.LayerNorm(num_structural),
            nn.Linear(num_structural, 64),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(64, 64),
            nn.GELU(),
        )

        # Fusion classification head (attn_pool + max_pool + structural = seq_channels*2 + 64)
        fusion_in = seq_channels * 2 + 64
        self.classifier = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(fusion_in, 128),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(128, num_classes),
        )

    def forward(self, char_ids: torch.Tensor, structural: torch.Tensor) -> torch.Tensor:
        # char_ids: [B, L], structural: [B, NUM_STRUCTURAL_FEATURES]
        emb = self.embedding(char_ids).transpose(1, 2)  # [B, E, L]

        c3 = self.conv_k3(emb)
        c5 = self.conv_k5(emb)
        c7 = self.conv_k7(emb)
        seq = self.seq_mix(torch.cat([c3, c5, c7], dim=1))  # [B, C, L]

        # Mask out PAD positions (char_ids == 0) before pooling
        pad_mask = (char_ids != 0).unsqueeze(1)  # [B, 1, L]
        seq_t = seq.transpose(1, 2)  # [B, L, C]

        attn_scores = self.attn_proj(seq_t).squeeze(-1)  # [B, L]
        attn_scores = attn_scores.masked_fill(char_ids == 0, -1e4)
        attn_weights = torch.softmax(attn_scores, dim=1).unsqueeze(-1)  # [B, L, 1]
        attn_pool = torch.sum(seq_t * attn_weights, dim=1)  # [B, C]

        masked_seq = seq.masked_fill(~pad_mask, -1e4)
        max_pool = torch.amax(masked_seq, dim=2)  # [B, C]

        struct_feat = self.struct_mlp(structural)  # [B, 64]
        fused = torch.cat([attn_pool, max_pool, struct_feat], dim=1)
        return self.classifier(fused)


def count_parameters(model: nn.Module) -> int:
    """Return total trainable parameter count."""
    return sum(p.numel() for p in model.parameters() if p.requires_grad)


class TemperatureScaledOnnxWrapper(nn.Module):
    """Wraps model logits with learned temperature scaling and softmax probabilities for ONNX."""

    def __init__(self, base_model: HybridUrlClassifier, temperature: float = 1.0) -> None:
        super().__init__()
        self.base_model = base_model
        self.register_buffer("temperature", torch.tensor(float(temperature), dtype=torch.float32))

    def forward(self, char_ids: torch.Tensor, structural: torch.Tensor) -> torch.Tensor:
        logits = self.base_model(char_ids, structural)
        return torch.softmax(logits / self.temperature, dim=1)


def dummy_inputs(batch_size: int = 1) -> tuple[torch.Tensor, torch.Tensor]:
    """Create dummy ONNX export/verification tensors."""
    return (
        torch.ones((batch_size, MAX_URL_LEN), dtype=torch.long),
        torch.zeros((batch_size, NUM_STRUCTURAL_FEATURES), dtype=torch.float32),
    )
