"""CWE-502: PyTorch 2.6 loads only weights unless it is told otherwise."""
import sys

import torch


def bad_allows_objects():
    return torch.load(sys.argv[1], weights_only=False)


def good_default():
    return torch.load(sys.argv[1])
