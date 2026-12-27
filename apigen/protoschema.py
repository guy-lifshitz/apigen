import re

_TOKEN = re.compile(r'\s+|("[^"\\\n]*")|([A-Za-z_][A-Za-z0-9_]*)|([0-9]+)|([{}()=;.])')
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_SCALARS = ("int64", "string")
_MASK = (1 << 64) - 1


def _tokens(text):
    out = []
    pos = 0
    while pos < len(text):
        found = _TOKEN.match(text, pos)
        if found is None:
            raise ValueError("unexpected character at offset %d" % pos)
        if found.lastindex is not None:
            out.append(found.group(found.lastindex))
        pos = found.end()
    return out


class _Reader:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        if self.pos >= len(self.tokens):
            raise ValueError("unexpected end of text")
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def expect(self, value):
        token = self.take()
        if token != value:
            raise ValueError("expected %s but found %s" % (value, token))

    def ident(self):
        token = self.take()
        if not _IDENT.match(token):
            raise ValueError("expected a name but found %s" % token)
        return token

    def number(self):
        token = self.take()
        if not token.isdigit():
            raise ValueError("expected a number but found %s" % token)
        value = int(token)
        if value < 1 or value > 536870911 or 19000 <= value <= 19999:
            raise ValueError("field number out of range: %s" % token)
        return value


def _read_message(reader):
    name = reader.ident()
    reader.expect("{")
    fields = []
    names = set()
    numbers = set()
    while reader.peek() != "}":
        first = reader.take()
        label = ""
        if first in ("optional", "repeated"):
            label = first
            first = reader.take()
        if not _IDENT.match(first):
            raise ValueError("expected a type but found %s" % first)
        field_name = reader.ident()
        reader.expect("=")
        number = reader.number()
        reader.expect(";")
        if field_name in names or number in numbers:
            raise ValueError("duplicate field in message %s" % name)
        names.add(field_name)
        numbers.add(number)
        fields.append({"name": field_name, "number": number, "type": first, "label": label})
    reader.expect("}")
    return {"name": name, "fields": fields}


def _reference(reader):
    dotted = reader.peek() == "."
    if dotted:
        reader.take()
    names = [reader.ident()]
    while dotted and reader.peek() == ".":
        reader.take()
        names.append(reader.ident())
    if not dotted:
        return None, names[0]
    return names[:-1], names[-1]


def _read_service(reader):
    name = reader.ident()
    reader.expect("{")
    methods = []
    names = set()
    while reader.peek() != "}":
        reader.expect("rpc")
        method = reader.ident()
        reader.expect("(")
        request = _reference(reader)
        reader.expect(")")
        reader.expect("returns")
        reader.expect("(")
        streaming = False
        if reader.peek() == "stream":
            reader.take()
            streaming = True
        reply = _reference(reader)
        reader.expect(")")
        reader.expect(";")
        if method in names:
            raise ValueError("duplicate method in service %s" % name)
        names.add(method)
        methods.append({"name": method, "request": request, "reply": reply, "server_streaming": streaming})
    reader.expect("}")
    return {"name": name, "methods": methods}


def parse(text):
    reader = _Reader(_tokens(text))
    reader.expect("syntax")
    reader.expect("=")
    reader.expect('"proto3"')
    reader.expect(";")
    reader.expect("package")
    parts = [reader.ident()]
    while reader.peek() == ".":
        reader.take()
        parts.append(reader.ident())
    reader.expect(";")
    messages = []
    services = []
    while reader.peek() is not None:
        word = reader.take()
        if word == "message":
            messages.append(_read_message(reader))
        elif word == "service":
            services.append(_read_service(reader))
        else:
            raise ValueError("unexpected %s" % word)
    known = [m["name"] for m in messages]
    if len(set(known)) != len(known):
        raise ValueError("duplicate message name")
    if len({s["name"] for s in services}) != len(services):
        raise ValueError("duplicate service name")
    for message in messages:
        for field in message["fields"]:
            if field["type"] not in _SCALARS and field["type"] not in known:
                raise ValueError("unknown type %s" % field["type"])
    for service in services:
        for method in service["methods"]:
            for key in ("request", "reply"):
                qualifier, bare = method[key]
                if qualifier is not None and qualifier != parts:
                    raise ValueError("unknown message in service %s" % service["name"])
                method[key] = bare
            if method["request"] not in known or method["reply"] not in known:
                raise ValueError("unknown message in service %s" % service["name"])
    return {"package": ".".join(parts), "messages": messages, "services": services}


def _index(model):
    return {m["name"]: m for m in model["messages"]}


def _varint(value):
    value &= _MASK
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def _check_int(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("an integer is required")
    if value < -(1 << 63) or value >= (1 << 63):
        raise ValueError("integer out of range")
    return value


def _check_text(value):
    if not isinstance(value, str):
        raise ValueError("a string is required")
    return value.encode("utf-8")


def _record(number, wire, payload):
    return _varint((number << 3) | wire) + payload


def _one(index, field, value, always):
    kind = field["type"]
    number = field["number"]
    if kind == "int64":
        value = _check_int(value)
        if value == 0 and not always:
            return b""
        return _record(number, 0, _varint(value))
    if kind == "string":
        data = _check_text(value)
        if not data and not always:
            return b""
        return _record(number, 2, _varint(len(data)) + data)
    data = _encode(index, index[kind], value)
    return _record(number, 2, _varint(len(data)) + data)


def _encode(index, message, obj):
    if not isinstance(obj, dict):
        raise ValueError("an object is required for %s" % message["name"])
    by_name = {f["name"]: f for f in message["fields"]}
    for key in obj:
        if key not in by_name:
            raise ValueError("unknown field %s" % key)
    out = bytearray()
    for field in sorted(message["fields"], key=lambda f: f["number"]):
        value = obj.get(field["name"])
        if value is None:
            continue
        if field["label"] == "repeated":
            if not isinstance(value, (list, tuple)):
                raise ValueError("a list is required for %s" % field["name"])
            if field["type"] == "int64":
                if value:
                    body = b"".join(_varint(_check_int(item)) for item in value)
                    out += _record(field["number"], 2, _varint(len(body)) + body)
            else:
                for item in value:
                    out += _one(index, field, item, True)
        else:
            out += _one(index, field, value, field["label"] == "optional")
    return bytes(out)


def encode(model, name, obj):
    index = _index(model)
    if name not in index:
        raise ValueError("unknown message %s" % name)
    return _encode(index, index[name], obj)


def _read_varint(data, pos):
    result = 0
    for shift in range(0, 70, 7):
        if pos >= len(data):
            raise ValueError("truncated varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result & _MASK, pos
    raise ValueError("varint is too long")


def _signed(value):
    return value - (1 << 64) if value >= (1 << 63) else value


def _packed(data):
    out = []
    pos = 0
    while pos < len(data):
        value, pos = _read_varint(data, pos)
        out.append(_signed(value))
    return out


def _decode(index, message, data):
    by_number = {f["number"]: f for f in message["fields"]}
    out = {}
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        number = tag >> 3
        wire = tag & 7
        if number == 0:
            raise ValueError("field number zero")
        raw = None
        if wire == 0:
            raw, pos = _read_varint(data, pos)
        elif wire == 1 or wire == 5:
            size = 8 if wire == 1 else 4
            if pos + size > len(data):
                raise ValueError("truncated record")
            pos += size
        elif wire == 2:
            size, pos = _read_varint(data, pos)
            if pos + size > len(data):
                raise ValueError("record is longer than the buffer")
            raw = data[pos:pos + size]
            pos += size
        else:
            raise ValueError("unsupported wire type %d" % wire)
        field = by_number.get(number)
        if field is None:
            continue
        kind = field["type"]
        repeated = field["label"] == "repeated"
        if kind == "int64":
            if wire == 0:
                values = [_signed(raw)]
            elif wire == 2 and repeated:
                values = _packed(raw)
            else:
                raise ValueError("wrong wire type for %s" % field["name"])
        elif wire != 2 or raw is None:
            raise ValueError("wrong wire type for %s" % field["name"])
        elif kind == "string":
            try:
                values = [raw.decode("utf-8")]
            except UnicodeDecodeError:
                raise ValueError("invalid text in %s" % field["name"])
        else:
            values = [_decode(index, index[kind], raw)]
        if repeated:
            out.setdefault(field["name"], []).extend(values)
        else:
            out[field["name"]] = values[-1]
    return out


def decode(model, name, data):
    index = _index(model)
    if name not in index:
        raise ValueError("unknown message %s" % name)
    return _decode(index, index[name], bytes(data))


def file_descriptor(model):
    from google.protobuf import descriptor_pb2

    proto = descriptor_pb2.FieldDescriptorProto
    out = descriptor_pb2.FileDescriptorProto()
    out.name = "service.proto"
    out.package = model["package"]
    out.syntax = "proto3"
    prefix = "." + model["package"] + "."
    for message in model["messages"]:
        target = out.message_type.add()
        target.name = message["name"]
        for field in message["fields"]:
            item = target.field.add()
            item.name = field["name"]
            item.number = field["number"]
            item.label = proto.LABEL_REPEATED if field["label"] == "repeated" else proto.LABEL_OPTIONAL
            if field["type"] == "int64":
                item.type = proto.TYPE_INT64
            elif field["type"] == "string":
                item.type = proto.TYPE_STRING
            else:
                item.type = proto.TYPE_MESSAGE
                item.type_name = prefix + field["type"]
            if field["label"] == "optional":
                item.proto3_optional = True
                item.oneof_index = len(target.oneof_decl)
                target.oneof_decl.add().name = "_" + field["name"]
    for service in model["services"]:
        target = out.service.add()
        target.name = service["name"]
        for method in service["methods"]:
            item = target.method.add()
            item.name = method["name"]
            item.input_type = prefix + method["request"]
            item.output_type = prefix + method["reply"]
            if method["server_streaming"]:
                item.server_streaming = True
    return out
