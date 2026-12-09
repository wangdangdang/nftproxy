# -*- coding: utf-8 -*-
"""
apkname.py —— 纯 Python 解析 APK 的应用名，不依赖 aapt。

Android 的 AndroidManifest.xml 和 resources.arsc 都是二进制格式：
  - AXML：chunk 化的 XML，字符串集中在字符串池里，属性值是资源 ID 引用
  - ARSC：资源表，按 package -> type -> entry 组织，字符串同样在字符串池

思路：
  1. 从 AXML 里找到 <application android:label="..."> 的值
  2. 值如果是资源 ID（0x7f...），去 ARSC 里按 ID 查出真正的字符串
  3. 只解这两棵结构，不做完整 XML/资源系统，够用且不引入依赖
"""
import struct

# ---- chunk 类型 ----
RES_STRING_POOL = 0x0001
RES_TABLE = 0x0002
RES_XML = 0x0003
RES_XML_START_ELEMENT = 0x0102
RES_XML_RESOURCE_MAP = 0x0180
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC = 0x0202

UTF8_FLAG = 0x100


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class StringPool:
    """RES_STRING_POOL_TYPE：AXML 和 ARSC 都用这个存字符串"""

    def __init__(self, data, start):
        self.ok = False
        header_size = _u16(data, start + 2)
        size = _u32(data, start + 4)
        self.count = _u32(data, start + 8)
        flags = _u32(data, start + 16)
        strings_start = _u32(data, start + 20)
        self.utf8 = bool(flags & UTF8_FLAG)

        offs = start + header_size
        offsets = []
        for i in range(self.count):
            try:
                offsets.append(_u32(data, offs + i * 4))
            except struct.error:
                break

        base = start + strings_start
        self.strings = []
        for off in offsets:
            p = base + off
            try:
                if self.utf8:
                    # utf16_length(变长) + utf8_length(变长) + 字节
                    n = data[p]
                    p += 2 if (n & 0x80) else 1
                    n = data[p]
                    if n & 0x80:
                        ln = ((n & 0x7F) << 8) | data[p + 1]
                        p += 2
                    else:
                        ln = n
                        p += 1
                    self.strings.append(data[p:p + ln].decode("utf-8", "replace"))
                else:
                    ln = _u16(data, p)
                    p += 2
                    if ln & 0x8000:
                        ln = ((ln & 0x7FFF) << 16) | _u16(data, p)
                        p += 2
                    self.strings.append(data[p:p + ln * 2].decode("utf-16-le", "replace"))
            except Exception:
                self.strings.append("")
        self.ok = True

    def get(self, i):
        if 0 <= i < len(self.strings):
            return self.strings[i]
        return ""


def parse_axml_label(axml):
    """
    从二进制 AndroidManifest.xml 里取 <application> 的 android:label。

    返回 (value, is_ref)：
      value  —— 字符串内容，或资源 ID（int）
      is_ref —— True 表示 value 是资源 ID，要去 ARSC 查
    """
    if len(axml) < 8 or _u16(axml, 0) != RES_XML:
        return None, False

    # 先拿到字符串池和 resource map
    pool = None
    res_map = []
    p = 8
    total = len(axml)
    while p + 8 <= total:
        ctype = _u16(axml, p)
        csize = _u32(axml, p + 4)
        if csize < 8:
            break
        if ctype == RES_STRING_POOL:
            pool = StringPool(axml, p)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - 8) // 4
            for i in range(n):
                res_map.append(_u32(axml, p + 8 + i * 4))
        p += csize

    if pool is None:
        return None, False

    # 遍历 start element，找 application 节点上的 label 属性
    p = 8
    while p + 8 <= total:
        ctype = _u16(axml, p)
        csize = _u32(axml, p + 4)
        if csize < 8:
            break
        if ctype == RES_XML_START_ELEMENT:
            body = p + _u16(axml, p + 2)  # 跳过 chunk header
            try:
                # <application> 的 body: ns(4) name(4) attrStart(2) attrSize(2) attrCount(2) ...
                name_idx = _u32(axml, body + 4)
                tag = pool.get(name_idx)
                attr_start = _u16(axml, body + 8)
                attr_size = _u16(axml, body + 10)
                attr_count = _u16(axml, body + 12)
            except struct.error:
                p += csize
                continue

            if tag == "application" and attr_size >= 20:
                abase = body + attr_start
                for i in range(attr_count):
                    a = abase + i * attr_size
                    try:
                        name_i = _u32(axml, a + 4)
                        raw_i = _u32(axml, a + 8)
                        dtype = axml[a + 15]
                        dval = _u32(axml, a + 16)
                    except (struct.error, IndexError):
                        continue
                    attr_name = pool.get(name_i)
                    if attr_name != "label":
                        continue
                    # type 0x03 = string，0x01 = reference
                    if dtype == 0x03:
                        return pool.get(dval), False
                    if dtype == 0x01:
                        return dval, True
                    if raw_i != 0xFFFFFFFF:
                        return pool.get(raw_i), False
        p += csize
    return None, False


class ArscTable:
    """资源表：按 (package, type, entry) 查值"""

    def __init__(self, data):
        self.entries = {}   # res_id -> string
        self._parse(data)

    def _parse(self, data):
        if len(data) < 12 or _u16(data, 0) != RES_TABLE:
            return
        total = len(data)
        # 顶层字符串池（全局字符串，值一般在这里）
        global_pool = None
        p = _u16(data, 2)
        while p + 8 <= total:
            ctype = _u16(data, p)
            csize = _u32(data, p + 4)
            if csize < 8:
                break
            if ctype == RES_STRING_POOL and global_pool is None:
                global_pool = StringPool(data, p)
            elif ctype == RES_TABLE_PACKAGE:
                self._parse_package(data, p, csize, global_pool)
            p += csize

    def _parse_package(self, data, start, pkg_size, global_pool):
        hdr = _u16(data, start + 2)
        pkg_id = _u32(data, start + 8)
        end = start + pkg_size
        p = start + hdr
        pool = global_pool
        while p + 8 <= end:
            ctype = _u16(data, p)
            csize = _u32(data, p + 4)
            if csize < 8:
                break
            if ctype == RES_STRING_POOL and pool is None:
                pool = StringPool(data, p)
            elif ctype == RES_TABLE_TYPE:
                self._parse_type(data, p, csize, pkg_id, pool)
            p += csize

    def _parse_type(self, data, start, size, pkg_id, pool):
        hdr = _u16(data, start + 2)
        type_id = data[start + 8]
        entry_count = _u32(data, start + 12)
        entries_start = _u32(data, start + 16)
        base = start + hdr
        idoff = base
        # 偏移数组后面紧跟 (可能存在的) 配置，再是 entries
        entries_base = start + entries_start
        for i in range(entry_count):
            try:
                eoff = _u32(data, idoff + i * 4)
            except struct.error:
                break
            if eoff == 0xFFFFFFFF:
                continue
            ep = entries_base + eoff
            if ep + 8 > start + size:
                continue
            # ResTable_entry: size(2) flags(2) key(4) 然后 Res_value: size(2) res0(1) type(1) data(4)
            try:
                vtype = data[ep + 11]
                vdata = _u32(data, ep + 12)
            except (struct.error, IndexError):
                continue
            if vtype == 0x03 and pool:  # TYPE_STRING
                s = pool.get(vdata)
                if s:
                    # res_id = pkg<<24 | type<<16 | entry
                    self.entries[(pkg_id << 24) | (type_id << 16) | i] = s

    def get(self, res_id):
        return self.entries.get(res_id)


def label_from_apk_parts(manifest_bytes, arsc_bytes):
    """给 AndroidManifest.xml + resources.arsc 的原始字节，返回应用名或 None"""
    try:
        val, is_ref = parse_axml_label(manifest_bytes)
        if val is None:
            return None
        if not is_ref:
            return str(val) or None
        if not arsc_bytes:
            return None
        table = ArscTable(arsc_bytes)
        s = table.get(int(val))
        return s or None
    except Exception:
        return None
