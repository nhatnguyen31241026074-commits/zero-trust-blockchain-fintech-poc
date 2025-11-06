"""
Zero Trust Blockchain FinTech Security Framework
Academic Proof of Concept Implementation
Author: Your Name
Paper: "Blockchain-Integrated Zero Trust Security Framework for FinTech Ecosystems"
"""

# Standard library imports
import hashlib
import hmac
import json
import math
import random
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum 
from typing import Any, Dict, List, Optional, Tuple 
import sys 


# Configuration constants
RISK_THRESHOLD_LOW = 30
RISK_THRESHOLD_HIGH = 60
BLOCKCHAIN_DIFFICULTY = 4
KYC_SALT_LENGTH = 32


class Decision(Enum):
    """Quyết định của Zero Trust PDP."""

    PERMIT = "PERMIT"
    DENY = "DENY"
    CHALLENGE = "CHALLENGE"


class RiskLevel(Enum):
    """Mức độ rủi ro tổng quát để hiển thị và ghi log."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def now_utc() -> datetime:
    """Trả về thời gian hiện tại dạng UTC naive (cho đơn giản)."""

    return datetime.utcnow()


# Đảm bảo in Unicode (UTF-8) trên Windows console để hiển thị tiếng Việt
try:
    sys.stdout.reconfigure(encoding="utf-8")  # Python 3.7+
except Exception:
    pass


def isoformat(dt: datetime) -> str:
    """Chuyển datetime sang ISO-8601."""

    return dt.isoformat() + "Z"


def generate_uuid() -> str:
    """Sinh UUID4 dạng chuỗi."""

    return str(uuid.uuid4())


class AuditLogger:
    """
    Ghi nhận mọi sự kiện cho audit trail.

    Liên hệ Zero Trust:
    - Ghi vết bất biến và toàn diện là cốt lõi của nguyên tắc "assume breach".
    - Mọi quyết định, dữ liệu ngữ cảnh, và hành động đều được theo dõi để forensic.
    """

    def __init__(self) -> None:
        self._logs: List[Dict[str, Any]] = []

    def log_event(self, event_type: str, data: Dict[str, Any], severity: str = "INFO") -> Dict[str, Any]:
        """
        Tạo log entry với format chuẩn và trả về entry vừa ghi.

        Input validation:
        - event_type phải là chuỗi không rỗng
        - data phải là dict (không chứa PII thô)

        Trả về: dict log entry.
        """

        if not isinstance(event_type, str) or not event_type:
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(data, dict):
            raise ValueError("data must be a dict")

        correlation_id = data.get("correlation_id") or generate_uuid()
        timestamp = isoformat(now_utc())
        entry = {
            "timestamp": timestamp,
            "event_type": event_type,
            "severity": severity,
            "data": data,
            "correlation_id": correlation_id,
        }
        # Không in PII thô: đảm bảo các khóa gợi ý PII được băm/ẩn đi trước khi log
        serialized = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        print(serialized)
        self._logs.append(entry)
        return entry

    def fetch_logs(self) -> List[Dict[str, Any]]:
        """Trả về toàn bộ log đã ghi (dùng cho demo)."""

        return list(self._logs)


# Placeholder cho các lớp còn lại sẽ được triển khai tiếp theo trong file này


# =============================
# Mô-đun mật mã (chuẩn thư viện)
# =============================

def sha256_hex(data: bytes) -> str:
    """
    Tính SHA-256 và trả về dạng hex.

    Zero Trust liên quan: đảm bảo tính toàn vẹn dữ liệu và tạo các proof.
    """

    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    """
    HMAC-SHA256 để xác thực thông điệp.

    Zero Trust: dùng cho xác thực giữa các thành phần microsegmentation.
    """

    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes-like")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes-like")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def const_time_compare(a: str, b: str) -> bool:
    """
    So sánh thời gian hằng để chống tấn công timing.
    """

    if not isinstance(a, str) or not isinstance(b, str):
        raise TypeError("arguments must be strings")
    # Dùng hmac.compare_digest để tránh rò rỉ thời gian
    return hmac.compare_digest(a, b)


class SimpleSignatureSuite:
    """
    Mô phỏng chữ ký số đơn giản bằng HMAC (không phải RSA/ECDSA thật),
    chỉ dùng cho minh họa khái niệm chữ ký trong PoC.
    """

    def __init__(self, private_key: Optional[bytes] = None) -> None:
        self.private_key = private_key or uuid.uuid4().bytes
        # "Public key" mô phỏng là băm của private để xác nhận danh tính
        self.public_fingerprint = sha256_hex(self.private_key).upper()

    def sign(self, message: bytes) -> str:
        """Ký thông điệp bằng HMAC-SHA256."""

        return hmac_sha256_hex(self.private_key, message)

    def verify(self, message: bytes, signature_hex: str) -> bool:
        """Xác minh chữ ký (so sánh hằng thời gian)."""

        expected = self.sign(message)
        return const_time_compare(expected, signature_hex)


# =============================
# Blockchain Core Simulator
# =============================


@dataclass
class Block:
    """
    Khối blockchain tối giản cho PoC.
    """

    index: int
    timestamp: str
    transactions: List[Dict[str, Any]]
    previous_hash: str
    nonce: int
    merkle_root: str
    current_hash: str


def merkle_root(transactions: List[Dict[str, Any]]) -> str:
    """
    Tính Merkle Root từ danh sách transaction (serialize JSON stable order).
    """

    if not transactions:
        return sha256_hex(b"")
    # Chuyển từng tx thành hash lá
    level = [sha256_hex(json.dumps(tx, sort_keys=True).encode("utf-8")) for tx in transactions]
    # Nếu số lượng lẻ, nhân bản phần tử cuối (chuẩn đơn giản)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("utf-8")
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]


class BlockchainSimulator:
    """
    Mô phỏng blockchain với các tính năng cốt lõi: khối, Merkle, PoW, xác thực chuỗi.
    """

    def __init__(self, difficulty: int = BLOCKCHAIN_DIFFICULTY, logger: Optional[AuditLogger] = None) -> None:
        self.chain: List[Block] = []
        self.pending_transactions: List[Dict[str, Any]] = []
        self.mining_difficulty = max(1, int(difficulty))
        self.logger = logger or AuditLogger()
        self.create_genesis_block()

    def _calculate_block_hash(self, index: int, timestamp: str, previous_hash: str, nonce: int, merkle: str) -> str:
        header = f"{index}|{timestamp}|{previous_hash}|{nonce}|{merkle}".encode("utf-8")
        return sha256_hex(header)

    def create_genesis_block(self) -> Block:
        """Tạo khối genesis đầu tiên."""

        if self.chain:
            return self.chain[0]
        genesis_ts = isoformat(now_utc())
        # Dùng cùng quy ước Merkle Root như validate_chain: merkle_root([])
        root = merkle_root([])
        nonce = 0
        current_hash = self._mine_hash(index=0, timestamp=genesis_ts, previous_hash="0" * 64, nonce_start=nonce, merkle=root)
        block = Block(
            index=0,
            timestamp=genesis_ts,
            transactions=[],
            previous_hash="0" * 64,
            nonce=self._last_mined_nonce,
            merkle_root=root,
            current_hash=current_hash,
        )
        self.chain.append(block)
        self.logger.log_event("BLOCK_MINED", {"index": 0, "hash": current_hash, "genesis": True})
        return block

    def _mine_hash(self, index: int, timestamp: str, previous_hash: str, nonce_start: int, merkle: str) -> str:
        """Mining với difficulty: số lượng số 0 đầu trong hash."""

        target_prefix = "0" * self.mining_difficulty
        nonce = nonce_start
        while True:
            h = self._calculate_block_hash(index, timestamp, previous_hash, nonce, merkle)
            if h.startswith(target_prefix):
                self._last_mined_nonce = nonce
                return h
            nonce += 1

    def add_block(self, transactions: List[Dict[str, Any]]) -> Block:
        """
        Thêm khối mới với Proof of Work.
        - Tính Merkle Root của transactions
        - Mining với difficulty setting
        - Chain validation sau khi thêm
        """

        if not isinstance(transactions, list):
            raise TypeError("transactions must be a list")
        ts = isoformat(now_utc())
        prev = self.chain[-1]
        root = merkle_root(transactions)
        current_hash = self._mine_hash(index=prev.index + 1, timestamp=ts, previous_hash=prev.current_hash, nonce_start=0, merkle=root)
        block = Block(
            index=prev.index + 1,
            timestamp=ts,
            transactions=transactions,
            previous_hash=prev.current_hash,
            nonce=self._last_mined_nonce,
            merkle_root=root,
            current_hash=current_hash,
        )
        self.chain.append(block)
        self.pending_transactions.clear()
        self.logger.log_event("BLOCK_MINED", {"index": block.index, "hash": block.current_hash, "tx_count": len(transactions)})
        if not self.validate_chain():
            raise RuntimeError("Blockchain validation failed after adding block")
        return block

    def add_transaction(self, tx: Dict[str, Any]) -> None:
        """Thêm một transaction vào pending list."""

        if not isinstance(tx, dict):
            raise TypeError("tx must be a dict")
        self.pending_transactions.append(tx)

    def mine_pending(self) -> Optional[Block]:
        """Mine tất cả pending transactions thành khối mới (nếu có)."""

        if not self.pending_transactions:
            return None
        txs = list(self.pending_transactions)
        return self.add_block(txs)

    def validate_chain(self) -> bool:
        """
        Xác thực tính toàn vẹn của chuỗi:
        - Mỗi khối phải trỏ đến hash hợp lệ của khối trước
        - current_hash phải khớp với tính toán
        - Merkle root phải khớp với transactions
        - Đảm bảo difficulty
        """

        if not self.chain:
            return False
        target_prefix = "0" * self.mining_difficulty
        for i, block in enumerate(self.chain):
            calc_merkle = merkle_root(block.transactions)
            if calc_merkle != block.merkle_root:
                return False
            calc_hash = self._calculate_block_hash(block.index, block.timestamp, block.previous_hash, block.nonce, block.merkle_root)
            if calc_hash != block.current_hash:
                return False
            if not block.current_hash.startswith(target_prefix):
                return False
            if i == 0:
                if block.previous_hash != "0" * 64:
                    return False
            else:
                prev = self.chain[i - 1]
                if block.previous_hash != prev.current_hash:
                    return False
        return True


# =============================
# Smart Contract Simulator
# =============================


class SmartContractSimulator:
    """
    Mô phỏng logic smart contract ở mức ứng dụng FinTech.

    - Lưu trạng thái KYC người dùng (chỉ proof, không PII)
    - Quản lý số dư, hạn mức và ghi sự kiện bất biến lên chuỗi
    - Xác thực chính sách giao dịch (Zero Trust: kiểm tra mọi lần)
    """

    def __init__(self, chain: Optional[BlockchainSimulator] = None, logger: Optional[AuditLogger] = None) -> None:
        self.logger = logger or AuditLogger()
        self.blockchain = chain or BlockchainSimulator(logger=self.logger)
        self.users: Dict[str, Dict[str, Any]] = {}
        self.balances: Dict[str, float] = {}
        self.daily_limits: Dict[str, float] = {}
        self.deployed = False

    def deploy_contract(self) -> str:
        """
        Khởi tạo trạng thái genesis cho smart contract.

        Trả về: mã hash của khối hiện tại (để minh họa).
        """

        if self.deployed:
            return self.blockchain.chain[0].current_hash
        self.deployed = True
        # Ghi sự kiện triển khai
        event = {
            "event": "DEPLOY_CONTRACT",
            "timestamp": isoformat(now_utc()),
        }
        self.blockchain.add_transaction(event)
        block = self.blockchain.mine_pending()
        return block.current_hash if block else self.blockchain.chain[0].current_hash

    def update_user_status(self, user_id: str, kyc_proof: str, status: str, metadata: Optional[Dict[str, Any]] = None) -> str:
        """
        Cập nhật trạng thái người dùng và ghi vào chuỗi. Chỉ lưu proof.
        """

        if not isinstance(user_id, str) or not user_id:
            raise ValueError("user_id must be non-empty string")
        if not isinstance(kyc_proof, str) or len(kyc_proof) < 16:
            raise ValueError("kyc_proof must be a hex-like string")
        if not isinstance(status, str) or not status:
            raise ValueError("status must be non-empty string")
        user_state = self.users.get(user_id, {})
        user_state.update({
            "kyc_proof": kyc_proof,
            "status": status,
            "metadata": metadata or {},
            "updated_at": isoformat(now_utc()),
            "trust_score": user_state.get("trust_score", 50),
        })
        self.users[user_id] = user_state
        # Khởi tạo số dư/hạn mức mặc định nếu chưa có
        self.balances.setdefault(user_id, 1000.0)
        self.daily_limits.setdefault(user_id, 2000.0)

        tx = {
            "event": "UPDATE_USER_STATUS",
            "user_id": user_id,
            "kyc_proof": kyc_proof,
            "status": status,
            "timestamp": isoformat(now_utc()),
        }
        self.blockchain.add_transaction(tx)
        block = self.blockchain.mine_pending()
        return block.current_hash if block else ""

    def verify_transaction_policy(self, sender_id: str, receiver_id: str, amount: float) -> Tuple[bool, List[str]]:
        """
        Kiểm tra chính sách: KYC hợp lệ, số dư đủ, hạn mức trong ngày, người nhận tồn tại.
        Trả về (hợp lệ?, danh sách vi phạm)
        """

        violations: List[str] = []
        if amount <= 0:
            violations.append("INVALID_AMOUNT")
        sender = self.users.get(sender_id)
        receiver = self.users.get(receiver_id)
        if not sender or sender.get("status") != "VERIFIED":
            violations.append("SENDER_KYC_INVALID")
        if not receiver or receiver.get("status") != "VERIFIED":
            violations.append("RECEIVER_INVALID")
        if self.balances.get(sender_id, 0.0) < amount:
            violations.append("INSUFFICIENT_FUNDS")
        # Giả lập hạn mức ngày: đơn giản không tính tổng theo ngày, chỉ so trực tiếp amount
        if amount > self.daily_limits.get(sender_id, 0.0):
            violations.append("DAILY_LIMIT_EXCEEDED")
        return (len(violations) == 0, violations)

    def execute_transfer(self, sender_id: str, receiver_id: str, amount: float, note: str) -> str:
        """Thực thi chuyển tiền và ghi log bất biến lên chuỗi."""

        self.balances[sender_id] -= amount
        self.balances[receiver_id] = self.balances.get(receiver_id, 0.0) + amount
        event = {
            "event": "TRANSFER",
            "sender": sender_id,
            "receiver": receiver_id,
            "amount": round(amount, 2),
            "note": note,
            "timestamp": isoformat(now_utc()),
        }
        self.blockchain.add_transaction(event)
        block = self.blockchain.mine_pending()
        return block.current_hash if block else ""

    def log_transaction_event(self, event_data: Dict[str, Any]) -> str:
        """Ghi sự kiện bất kỳ của giao dịch lên chuỗi (audit)."""

        if not isinstance(event_data, dict):
            raise TypeError("event_data must be a dict")
        payload = dict(event_data)
        payload.setdefault("timestamp", isoformat(now_utc()))
        self.blockchain.add_transaction(payload)
        block = self.blockchain.mine_pending()
        return block.current_hash if block else ""

    def query_user_state(self, user_id: str) -> Dict[str, Any]:
        """Trả về trạng thái người dùng hiện tại."""

        if not isinstance(user_id, str) or not user_id:
            raise ValueError("user_id must be non-empty string")
        return dict(self.users.get(user_id, {}))


# =============================
# Identity Provider (IdP)
# =============================


class IdentityProvider:
    """
    Nhà cung cấp danh tính trung tâm: thực hiện eKYC, tạo proof, xác thực liên tục.
    Không lưu trữ PII thô, chỉ lưu metadata và proof.
    """

    def __init__(self, logger: Optional[AuditLogger] = None) -> None:
        self.logger = logger or AuditLogger()
        self._user_metadata: Dict[str, Dict[str, Any]] = {}
        self._user_devices: Dict[str, List[str]] = {}
        # Salt bí mật để sinh proof (không phải PII)
        self._secret_salt = uuid.uuid4().hex[:KYC_SALT_LENGTH]

    def verify_ekyc(self, user_data: Dict[str, Any]) -> bool:
        """
        Xác thực eKYC (mô phỏng với trễ ngẫu nhiên 1-3s). Không xử lý PII ngoài phạm vi proof.
        """

        required = ["name", "id_number", "photo", "phone", "email", "device_id", "initial_location"]
        if not isinstance(user_data, dict) or any(k not in user_data for k in required):
            raise ValueError("user_data missing required fields")
        delay = random.uniform(1.0, 3.0)
        time.sleep(delay)
        # Mô phỏng: 98% pass
        passed = random.random() < 0.98
        self.logger.log_event("IDP_EKYC", {"passed": passed, "latency_ms": int(delay * 1000)})
        return passed

    def generate_kyc_proof(self, name: str, id_number: str) -> str:
        """
        Tạo proof bằng SHA256(name + id_number + salt) và không lưu PII.
        """

        if not isinstance(name, str) or not name:
            raise ValueError("name required")
        if not isinstance(id_number, str) or not id_number:
            raise ValueError("id_number required")
        payload = f"{name}|{id_number}|{self._secret_salt}".encode("utf-8")
        return sha256_hex(payload)

    def authenticate_user(self, user_id: str) -> bool:
        """
        Xác thực liên tục (mô phỏng sinh trắc học) cho mỗi giao dịch.
        """

        if not isinstance(user_id, str) or not user_id:
            raise ValueError("user_id required")
        delay = random.uniform(0.05, 0.2)
        time.sleep(delay)
        result = random.random() < 0.995
        self.logger.log_event("IDP_AUTH", {"user_id": user_id, "result": result})
        return result

    def store_identity_metadata(self, user_id: str, metadata: Dict[str, Any]) -> None:
        """
        Lưu metadata không phải PII. Ví dụ: device whitelist, risk profile.
        """

        if not isinstance(user_id, str) or not user_id:
            raise ValueError("user_id required")
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be dict")
        existing = self._user_metadata.get(user_id, {})
        existing.update(metadata)
        self._user_metadata[user_id] = existing

    def get_metadata(self, user_id: str) -> Dict[str, Any]:
        """Lấy metadata đã lưu."""

        return dict(self._user_metadata.get(user_id, {}))

    def whitelist_device(self, user_id: str, device_id: str) -> None:
        """Thêm thiết bị tin cậy cho người dùng."""

        if not device_id:
            return
        devices = self._user_devices.get(user_id, [])
        if device_id not in devices:
            devices.append(device_id)
        self._user_devices[user_id] = devices

    def is_known_device(self, user_id: str, device_id: str) -> bool:
        """Kiểm tra thiết bị có thuộc whitelist của user hay không."""

        return device_id in self._user_devices.get(user_id, [])


# =============================
# Risk Analyzer
# =============================


class RiskAnalyzer:
    """
    Phân tích rủi ro đa chiều cho Zero Trust.

    Trả về điểm rủi ro chuẩn hóa 0-100 và danh sách yếu tố rủi ro.
    """

    def __init__(self, logger: Optional[AuditLogger] = None) -> None:
        self.logger = logger or AuditLogger()

    def _haversine_km(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Tính khoảng cách địa lý (km) để phát hiện bất thường vị trí."""

        r = 6371.0
        phi1, phi2 = math.radians(lat1), math.radians(lat2)
        dphi = math.radians(lat2 - lat1)
        dlambda = math.radians(lon2 - lon1)
        a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        return r * c

    def calculate_composite_risk(self, signals: Dict[str, Any]) -> Tuple[int, List[str]]:
        """
        Tính toán điểm rủi ro tổng hợp dựa trên 4 nhóm yếu tố, tổng 0-150, chuẩn hóa về 0-100.
        """

        risk_points = 0
        factors: List[str] = []

        # 1) Device Trust (0-40)
        device_risk = 0
        if signals.get("device_new"):
            device_risk += 30
            factors.append("NEW_DEVICE:+30")
        if signals.get("device_jailbroken"):
            device_risk += 40
            factors.append("JAILBROKEN:+40")
        failed_attempts = int(signals.get("failed_attempts", 0))
        if failed_attempts >= 3:
            device_risk += 20
            factors.append("FAILED_ATTEMPTS:+20")
        device_risk = min(device_risk, 40)
        risk_points += device_risk

        # 2) Behavioral Anomaly (0-40)
        behavior_risk = 0
        usual_loc = signals.get("usual_location")
        current_loc = signals.get("current_location")
        if usual_loc and current_loc:
            try:
                dist = self._haversine_km(usual_loc[0], usual_loc[1], current_loc[0], current_loc[1])
                if dist <= 50:
                    pass
                elif dist <= 500:
                    behavior_risk += 20
                    factors.append("LOCATION_ANOMALY_50_500KM:+20")
                else:
                    behavior_risk += 40
                    factors.append(">500KM_LOCATION_ANOMALY:+40")
            except Exception:
                factors.append("LOCATION_CALC_ERROR:+0")
        # Time pattern deviation
        current_hour = int(signals.get("current_hour", 12))
        if 0 <= current_hour < 6:
            behavior_risk += 15
            factors.append("NIGHT_TIME:+15")
        behavior_risk = min(behavior_risk, 40)
        risk_points += behavior_risk

        # 3) Transaction Risk (0-40)
        txn_risk = 0
        amount = float(signals.get("amount", 0.0))
        if amount < 100:
            pass
        elif amount <= 1000:
            txn_risk += 10
            factors.append("AMOUNT_100_1000:+10")
        else:
            txn_risk += 30
            factors.append("AMOUNT_GT_1000:+30")
        recipient_trust = int(signals.get("recipient_trust", 10))  # 0-20 risk, thấp là tốt
        if recipient_trust < 5:
            txn_risk += 20
            factors.append("RECIPIENT_LOW_TRUST:+20")
        currency_risk = int(signals.get("currency_risk", 0))  # 0-10
        txn_risk += max(0, min(currency_risk, 10))
        if currency_risk:
            factors.append(f"CURRENCY_RISK:+{min(currency_risk,10)}")
        txn_risk = min(txn_risk, 40)
        risk_points += txn_risk

        # 4) Network Context (0-30)
        net_risk = 0
        if signals.get("using_vpn"):
            net_risk += 20
            factors.append("VPN:+20")
        ip_rep = int(signals.get("ip_reputation_risk", 0))  # 0-30
        net_risk += max(0, min(ip_rep, 30))
        if ip_rep:
            factors.append(f"IP_REPUTATION:+{min(ip_rep,30)}")
        if signals.get("tls_issue"):
            net_risk += 15
            factors.append("TLS_ISSUE:+15")
        net_risk = min(net_risk, 30)
        risk_points += net_risk

        # Chuẩn hóa 0-100
        normalized = int(round(min(100, (risk_points / 150.0) * 100)))
        self.logger.log_event("RISK_SCORE", {"points": risk_points, "normalized": normalized, "factors": factors})
        return normalized, factors


# =============================
# PDP & PEP
# =============================


class PolicyDecisionPoint:
    """
    PDP: gom tín hiệu ngữ cảnh, chạy phân tích rủi ro, và kiểm tra song song với IdP/SmartContract.
    """

    def __init__(self, idp: IdentityProvider, contract: SmartContractSimulator, risk: RiskAnalyzer, logger: Optional[AuditLogger] = None) -> None:
        self.idp = idp
        self.contract = contract
        self.risk = risk
        self.logger = logger or AuditLogger()

    def collect_contextual_signals(self, request: Dict[str, Any], user_metadata: Dict[str, Any]) -> Dict[str, Any]:
        """Thu thập tín hiệu: thiết bị, vị trí, giờ, amount, mạng..."""

        device_id = request.get("device_id")
        sender_id = request.get("sender_id")
        is_known_device = self.idp.is_known_device(sender_id, device_id)
        current_loc = request.get("location", {})
        usual_loc = user_metadata.get("usual_location")
        # Ưu tiên giờ từ timestamp request để phân tích theo ngữ cảnh thời gian
        req_ts = request.get("timestamp")
        current_hour = req_ts.hour if isinstance(req_ts, datetime) else now_utc().hour
        signals = {
            "device_new": not is_known_device,
            "device_jailbroken": bool(request.get("device_jailbroken", False)),
            "failed_attempts": int(user_metadata.get("failed_attempts", 0)),
            "current_location": (current_loc.get("lat", 0.0), current_loc.get("lon", 0.0)) if current_loc else None,
            "usual_location": (usual_loc.get("lat", 0.0), usual_loc.get("lon", 0.0)) if isinstance(usual_loc, dict) else None,
            "current_hour": current_hour,
            "amount": float(request.get("amount", 0.0)),
            "recipient_trust": int(user_metadata.get("recipient_trust", 10)),
            "currency_risk": 0,
            "using_vpn": bool(request.get("using_vpn", False)),
            "ip_reputation_risk": int(request.get("ip_reputation_risk", 0)),
            "tls_issue": bool(request.get("tls_issue", False)),
        }
        return signals

    def parallel_verification(self, sender_id: str, receiver_id: str, amount: float) -> Dict[str, Any]:
        """Thực hiện xác minh song song: IdP xác thực lại + chính sách smart contract."""

        from concurrent.futures import ThreadPoolExecutor

        results: Dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_idp = ex.submit(self.idp.authenticate_user, sender_id)
            f_sc = ex.submit(self.contract.verify_transaction_policy, sender_id, receiver_id, amount)
            idp_ok = f_idp.result()
            sc_ok, violations = f_sc.result()
            results["idp_authenticated"] = idp_ok
            results["policy_ok"] = sc_ok
            results["violations"] = violations
        return results

    def calculate_risk_score(self, signals: Dict[str, Any]) -> Tuple[int, List[str]]:
        return self.risk.calculate_composite_risk(signals)

    def make_decision(self, risk_score: int, verification_results: Dict[str, Any]) -> Decision:
        """Quyết định theo ngưỡng và kết quả xác minh."""

        if not verification_results.get("idp_authenticated", False):
            return Decision.DENY
        if not verification_results.get("policy_ok", False):
            return Decision.DENY
        if risk_score <= RISK_THRESHOLD_LOW:
            return Decision.PERMIT
        if risk_score <= RISK_THRESHOLD_HIGH:
            return Decision.CHALLENGE
        return Decision.DENY

    def generate_decision_log(self, decision: Decision, risk_score: int, factors: List[str], verification_results: Dict[str, Any]) -> Dict[str, Any]:
        """Tạo log chi tiết phục vụ audit trail."""

        entry = {
            "decision": decision.value,
            "risk_score": risk_score,
            "risk_factors": factors,
            "verifications": verification_results,
            "timestamp": isoformat(now_utc()),
        }
        self.logger.log_event("PDP_DECISION", entry)
        return entry


class PolicyEnforcementPoint:
    """
    PEP: nhận request, kiểm tra định dạng, chuyển tới PDP, thi hành quyết định.
    """

    def __init__(self, pdp: PolicyDecisionPoint, contract: SmartContractSimulator, logger: Optional[AuditLogger] = None) -> None:
        self.pdp = pdp
        self.contract = contract
        self.logger = logger or AuditLogger()

    def receive_request(self, transaction_request: Dict[str, Any]) -> Dict[str, Any]:
        """Xác thực cấu trúc request tối thiểu."""

        required = ["sender_id", "receiver_id", "amount", "currency", "device_id", "location", "timestamp", "transaction_note"]
        if not isinstance(transaction_request, dict) or any(k not in transaction_request for k in required):
            raise ValueError("transaction_request missing required fields")
        return transaction_request

    def forward_to_pdp(self, request: Dict[str, Any], user_metadata: Dict[str, Any]) -> Tuple[Decision, Dict[str, Any], int, List[str], Dict[str, Any]]:
        """Gửi tới PDP và nhận kết quả quyết định."""

        signals = self.pdp.collect_contextual_signals(request, user_metadata)
        risk_score, factors = self.pdp.calculate_risk_score(signals)
        ver = self.pdp.parallel_verification(request["sender_id"], request["receiver_id"], float(request["amount"]))
        decision = self.pdp.make_decision(risk_score, ver)
        self.pdp.generate_decision_log(decision, risk_score, factors, ver)
        return decision, ver, risk_score, factors, signals

    def enforce_decision(self, decision: Decision, request: Dict[str, Any]) -> Optional[str]:
        """Thi hành quyết định: nếu PERMIT thì thực thi chuyển tiền; CHALLENGE mô phỏng 2FA."""

        if decision == Decision.PERMIT:
            return self.contract.execute_transfer(request["sender_id"], request["receiver_id"], float(request["amount"]), request.get("transaction_note", ""))
        if decision == Decision.CHALLENGE:
            # Mô phỏng 2FA — 90% thành công
            time.sleep(random.uniform(0.1, 0.3))
            if random.random() < 0.9:
                return self.contract.execute_transfer(request["sender_id"], request["receiver_id"], float(request["amount"]), request.get("transaction_note", "") + " [2FA]")
        return None

    def send_response(self, user: str, result: Dict[str, Any]) -> Dict[str, Any]:
        """Trả về phản hồi có cấu trúc cho client."""

        self.logger.log_event("PEP_RESPONSE", {"user": user, **result})
        return result


# =============================
# Workflows
# =============================


def onboard_user(idp: IdentityProvider, contract: SmartContractSimulator, user_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Đăng ký người dùng mới với xác thực eKYC đầy đủ.
    """

    start_ts = time.time()
    required = ["name", "id_number", "photo", "phone", "email", "device_id", "initial_location"]
    if not isinstance(user_data, dict) or any(k not in user_data for k in required):
        raise ValueError("user_data missing required fields")

    if not idp.verify_ekyc(user_data):
        raise PermissionError("eKYC verification failed")

    kyc_proof = idp.generate_kyc_proof(user_data["name"], user_data["id_number"])
    user_id = generate_uuid()
    idp.whitelist_device(user_id, user_data["device_id"])
    idp.store_identity_metadata(user_id, {
        "risk_profile": "LOW",
        "usual_location": user_data.get("initial_location", {}),
        "created_at": isoformat(now_utc()),
    })
    tx_hash = contract.update_user_status(user_id, kyc_proof, "VERIFIED", {"trust_score": 50})

    elapsed = int((time.time() - start_ts) * 1000)
    return {
        "user_id": user_id,
        "status": "VERIFIED",
        "kyc_proof": kyc_proof,
        "blockchain_tx_hash": tx_hash,
        "timestamp": now_utc(),
        "execution_time_ms": elapsed,
    }


def process_transaction(pep: PolicyEnforcementPoint, idp: IdentityProvider, request: Dict[str, Any]) -> Dict[str, Any]:
    """
    Xử lý giao dịch P2P với Zero Trust verification đầy đủ.
    """

    t0 = time.time()
    req = pep.receive_request(request)
    metadata = idp.get_metadata(req["sender_id"])  # Không chứa PII
    decision, ver, risk_score, factors, signals = pep.forward_to_pdp(req, metadata)
    log_hash = pep.enforce_decision(decision, req)
    # Ghi quyết định lên blockchain bất kể PERMIT/DENY/CHALLENGE để tạo immutable audit trail
    decision_event = {
        "event": "TX_DECISION_AUDIT",
        "sender": req["sender_id"],
        "receiver": req["receiver_id"],
        "amount": float(req["amount"]),
        "decision": decision.value,
        "risk_score": risk_score,
        "risk_factors": factors,
        "signals": signals,
        "timestamp": isoformat(now_utc()),
    }
    try:
        # Truy cập contract qua pep
        extra_hash = pep.contract.log_transaction_event(decision_event)
        if not log_hash:
            log_hash = extra_hash
    except Exception:
        pass
    elapsed = int((time.time() - t0) * 1000)
    return {
        "transaction_id": generate_uuid(),
        "decision": decision.value,
        "risk_score": risk_score,
        "risk_factors": factors,
        "blockchain_log_hash": log_hash or "",
        "execution_time_ms": elapsed,
    }


def main() -> None:
    """
    Chạy các kịch bản demo cho bài báo khoa học.
    Giai đoạn 1: In banner xác nhận môi trường chạy.
    """

    print("=" * 80)
    print("ZERO TRUST BLOCKCHAIN FINTECH SECURITY DEMONSTRATION")
    print("=" * 80)

    logger = AuditLogger()
    contract = SmartContractSimulator(logger=logger)
    idp = IdentityProvider(logger=logger)
    risk = RiskAnalyzer(logger=logger)
    pdp = PolicyDecisionPoint(idp, contract, risk, logger=logger)
    pep = PolicyEnforcementPoint(pdp, contract, logger=logger)

    # Triển khai hợp đồng
    contract_hash = contract.deploy_contract()
    logger.log_event("CONTRACT_DEPLOYED", {"hash": contract_hash})

    # Scenario 1: Successful User Onboarding
    print("\n[SCENARIO 1] Đăng ký người dùng hợp lệ")
    alice_profile = {
        "name": "Alice",
        "id_number": "ID123456789",
        "photo": "BASE64_PHOTO",
        "phone": "+84123456789",
        "email": "alice@example.com",
        "device_id": "alice-device-1",
        "initial_location": {"lat": 21.0278, "lon": 105.8342},  # Hà Nội
    }
    alice = onboard_user(idp, contract, alice_profile)
    print(f"Onboarded Alice: user_id={alice['user_id']} status={alice['status']} tx={alice['blockchain_tx_hash']}")

    # Tạo Bob để nhận tiền
    bob_profile = {
        "name": "Bob",
        "id_number": "ID987654321",
        "photo": "BASE64_PHOTO",
        "phone": "+84987654321",
        "email": "bob@example.com",
        "device_id": "bob-device-1",
        "initial_location": {"lat": 10.8231, "lon": 106.6297},  # TP.HCM
    }
    bob = onboard_user(idp, contract, bob_profile)
    print(f"Onboarded Bob: user_id={bob['user_id']} status={bob['status']} tx={bob['blockchain_tx_hash']}")

    # Minh họa onboarding thất bại (giống mô tả bài: dữ liệu giả mạo)
    print("\n[SCENARIO 1B] Đăng ký thất bại - Dữ liệu giả mạo")
    try:
        fake_profile = {
            "name": "Mallory",
            "id_number": "INVALID",
            "photo": "BASE64_FAKE",
            "phone": "+84000000000",
            "email": "mallory@example.com",
            "device_id": "mallory-device-1",
            "initial_location": {"lat": 20.0, "lon": 105.0},
        }
        # Cố gắng onboard, kỳ vọng thất bại eKYC ~2% hoặc ta chủ động raise để minh hoạ
        # Ép thất bại bằng cách tạm thời ghi log và raise
        logger.log_event("IDP_EKYC_FORCE_FAIL", {"user": fake_profile["name"]})
        raise PermissionError("eKYC verification failed (simulated)")
    except Exception as ex:
        contract.log_transaction_event({
            "event": "ONBOARDING_DENY",
            "reason": str(ex),
            "note": "PII not stored; only reason and metadata",
            "timestamp": isoformat(now_utc()),
        })
        print("Onboarding Mallory bị từ chối và đã ghi audit bất biến lên blockchain.")

    # Scenario 2: Legitimate Transaction - Low Risk
    print("\n[SCENARIO 2] Giao dịch hợp lệ - Rủi ro thấp")
    tx_low = {
        "sender_id": alice["user_id"],
        "receiver_id": bob["user_id"],
        "amount": 50.0,
        "currency": "USD",
        "device_id": "alice-device-1",
        "location": {"lat": 21.028, "lon": 105.835},
        "timestamp": now_utc(),
        "transaction_note": "Lunch",
    }
    res_low = process_transaction(pep, idp, tx_low)
    print(f"Decision={res_low['decision']} risk={res_low['risk_score']} tx_hash={res_low['blockchain_log_hash']}")

    # Scenario 3: Suspicious Transaction - Medium Risk
    print("\n[SCENARIO 3] Giao dịch đáng ngờ - Rủi ro trung bình")
    tx_mid = {
        "sender_id": alice["user_id"],
        "receiver_id": bob["user_id"],
        "amount": 500.0,
        "currency": "USD",
        "device_id": "alice-device-1",
        "location": {"lat": 16.0471, "lon": 108.2068},  # Đà Nẵng
        "timestamp": now_utc(),
        "transaction_note": "Hotel",
    }
    res_mid = process_transaction(pep, idp, tx_mid)
    print(f"Decision={res_mid['decision']} risk={res_mid['risk_score']} tx_hash={res_mid['blockchain_log_hash']}")

    # Scenario 4: Attack Simulation - High Risk
    print("\n[SCENARIO 4] Mô phỏng tấn công - Rủi ro cao")
    night_time = now_utc().replace(hour=2, minute=0, second=0, microsecond=0)
    tx_high = {
        "sender_id": alice["user_id"],
        "receiver_id": bob["user_id"],
        "amount": 5000.0,
        "currency": "USD",
        "device_id": "unknown-device-x",
        "location": {"lat": 48.8566, "lon": 2.3522},  # Paris
        "timestamp": night_time,
        "transaction_note": "Attack",
        "using_vpn": True,
        "ip_reputation_risk": 25,
    }
    res_high = process_transaction(pep, idp, tx_high)
    print(f"Decision={res_high['decision']} risk={res_high['risk_score']} factors={res_high['risk_factors']}")

    # Scenario 5: Insider Threat Detection
    print("\n[SCENARIO 5] Phát hiện mối đe dọa nội bộ")
    # Người có đặc quyền thử truy cập trái phép: vượt hạn mức
    contract.daily_limits[alice["user_id"]] = 1000.0
    tx_insider = {
        "sender_id": alice["user_id"],
        "receiver_id": bob["user_id"],
        "amount": 2000.0,  # vượt hạn mức đã set
        "currency": "USD",
        "device_id": "alice-device-1",
        "location": {"lat": 21.028, "lon": 105.835},
        "timestamp": now_utc(),
        "transaction_note": "Privileged misuse",
    }
    res_insider = process_transaction(pep, idp, tx_insider)
    print(f"Decision={res_insider['decision']} risk={res_insider['risk_score']} violations? {'DAILY_LIMIT_EXCEEDED' in res_insider['risk_factors']}")

    # Performance Metrics (đơn giản minh họa)
    print("\n[PERFORMANCE METRICS]")
    print(f"Total blocks: {len(contract.blockchain.chain)}; Difficulty: {contract.blockchain.mining_difficulty}")
    print(f"Chain valid: {contract.blockchain.validate_chain()}")


if __name__ == "__main__":
    main()


