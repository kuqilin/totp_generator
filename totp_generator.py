import hmac
import hashlib
import base64
import struct
import time
import argparse
from typing import Optional


def generate_totp_by_secret(
    secret: str,
    algorithm: str = 'SHA1',
    digits: int = 6,
    period: int = 30,
    current_time: Optional[int] = None
) -> str:
    """
    仅使用密钥生成 TOTP 验证码（使用默认参数，适配绝大多数场景）

    Args:
        secret: TOTP 密钥（base32 编码，大小写/空格/填充符均可）
        algorithm: 哈希算法 (SHA1, SHA256, SHA512)，默认 SHA1
        digits: 验证码位数，默认 6 位
        period: 验证码有效期（秒），默认 30 秒
        current_time: 自定义时间戳（测试用）

    Returns:
        数字验证码字符串
    """
    # 设置默认时间戳（当前时间）
    if current_time is None:
        current_time = int(time.time())

    # 1. 计算时间计数器（将时间按 period 分割）
    counter = struct.pack('>Q', int(current_time / period))  # >Q 表示大端序的8字节无符号整数

    # 2. 处理密钥：标准化 + 补全填充 + base32 解码
    try:
        # 标准化：大写、去除空格
        secret_clean = secret.strip().upper().replace(' ', '')
        # 补全 base32 填充符（=），确保长度是 8 的倍数
        padding_len = (8 - len(secret_clean) % 8) % 8
        secret_padded = secret_clean + '=' * padding_len
        # base32 解码为字节
        secret_bytes = base64.b32decode(secret_padded, casefold=True)
    except base64.binascii.Error as e:
        raise ValueError(f"密钥格式错误（必须是 base32 编码）：{e}")

    # 3. 选择哈希算法并计算 HMAC
    hash_map = {
        'SHA1': hashlib.sha1,
        'SHA256': hashlib.sha256,
        'SHA512': hashlib.sha512
    }
    if algorithm not in hash_map:
        raise ValueError(f"不支持的算法：{algorithm}，仅支持 SHA1/SHA256/SHA512")

    hmac_result = hmac.new(secret_bytes, counter, hash_map[algorithm]).digest()

    # 4. 动态截断获取验证码核心数值
    offset = hmac_result[-1] & 0x0F  # 取最后1字节的低4位作为偏移量
    code_int = struct.unpack('>I', hmac_result[offset:offset+4])[0] & 0x7FFFFFFF  # 转为整数并去掉最高位

    # 5. 生成指定位数的验证码（补零）
    otp = code_int % (10 ** digits)
    return f"{otp:0{digits}d}"


def main():
    """命令行入口：直接输入密钥生成验证码"""
    parser = argparse.ArgumentParser(description='仅使用密钥生成 TOTP 验证码（默认：SHA1/6位/30秒）')
    parser.add_argument('secret', help='TOTP 密钥（base32 编码，如：JBSWY3DPEHPK3PXP）')
    parser.add_argument('--algorithm', '-a', default='SHA1', help='哈希算法（SHA1/SHA256/SHA512）')
    parser.add_argument('--digits', '-d', type=int, default=6, help='验证码位数（6/7/8）')
    parser.add_argument('--period', '-p', type=int, default=30, help='有效期（秒）')
    parser.add_argument('--show-time', '-t', action='store_true', help='显示剩余有效时间')

    args = parser.parse_args()

    try:
        # 生成验证码
        otp = generate_totp_by_secret(
            secret=args.secret,
            algorithm=args.algorithm,
            digits=args.digits,
            period=args.period
        )

        # 输出结果
        print(f"\n✅ 生成的验证码：{otp}")

        # 显示剩余有效时间
        if args.show_time:
            current_time = int(time.time())
            remaining = args.period - (current_time % args.period)
            print(f"⏳ 剩余有效时间：{remaining} 秒")

    except Exception as e:
        print(f"\n❌ 错误：{e}")


if __name__ == "__main__":
    main()
