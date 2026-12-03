#include "profile.h"
#include "cipher.h"
#include <QJsonDocument>
#include <QSet>
#include <QString>
#include <yaml.h>

namespace {
using Index = int;
struct Parser {
    yaml_parser_t p;
    bool valid = yaml_parser_initialize(&p);
    ~Parser() { if (valid) yaml_parser_delete(&p); }
    void input(const QByteArray &text) {
        yaml_parser_set_input_string(&p, reinterpret_cast<const unsigned char *>(text.constData()), text.size());
    }
};
struct Document {
    yaml_document_t d;
    bool owned = false;
    ~Document() { if (owned) yaml_document_delete(&d); }
    bool load(Parser &p) { owned = p.valid && yaml_parser_load(&p.p, &d); return owned; }
};

bool bounded(const QByteArray &text) {
    Parser parser;
    if (!parser.valid) return false;
    parser.input(text);
    int depth=0, docs=0, count=0;
    for (;;) {
        yaml_event_t e;
        if (++count > 120000 || !yaml_parser_parse(&parser.p, &e)) return false;
        bool end = e.type == YAML_STREAM_END_EVENT;
        bool ok = true;
        switch (e.type) {
        case YAML_DOCUMENT_START_EVENT: ok = ++docs == 1; break;
        case YAML_ALIAS_EVENT: ok=false; break;
        case YAML_SCALAR_EVENT: ok=!e.data.scalar.tag; if (e.data.scalar.anchor) return false; break;
        case YAML_MAPPING_START_EVENT: ok=(++depth)<=40 && !e.data.mapping_start.tag; break;
        case YAML_SEQUENCE_START_EVENT: ok=(++depth)<=40 && !e.data.sequence_start.tag; break;
        case YAML_MAPPING_END_EVENT: case YAML_SEQUENCE_END_EVENT: --depth; break;
        default: break;
        }
        yaml_event_delete(&e);
        if (!ok) return false;
        if (end) return docs == 1 && depth == 0;
    }
}

QString keyName(const yaml_node_t *node) {
    if (!node || node->type != YAML_SCALAR_NODE) return {};
    return QString::fromUtf8(reinterpret_cast<const char *>(node->data.scalar.value), node->data.scalar.length);
}

bool check(yaml_document_t *doc,const yaml_node_t *node) {
    if (!node) return false;
    if (node->type==YAML_SEQUENCE_NODE) {
        for (auto it=node->data.sequence.items.start;it!=node->data.sequence.items.top;++it)
            if (!check(doc,yaml_document_get_node(doc,*it))) return false;
    } else if (node->type==YAML_MAPPING_NODE) {
        QSet<QString> keys;
        for (auto it=node->data.mapping.pairs.start;it!=node->data.mapping.pairs.top;++it) {
            const auto key=keyName(yaml_document_get_node(doc,it->key)).toCaseFolded();
            if (key.isEmpty() || key=="<<" || keys.contains(key)) return false;
            keys.insert(key);
            if (!check(doc,yaml_document_get_node(doc,it->value))) return false;
        }
    }
    return true;
}

// Resolve and flatten merge keys ("<<") so canonical output never relies on anchors.
bool expand(yaml_document_t *doc, const yaml_node_t *node, QSet<const yaml_node_t*> &stack);
bool expand(yaml_document_t *doc, const yaml_node_t *node, QSet<const yaml_node_t*> &stack) {
    if (!node) return false;
    if (stack.contains(node)) return false;
    if (node->type == YAML_SEQUENCE_NODE) {
        stack.insert(node);
        for (auto it=node->data.sequence.items.start; it!=node->data.sequence.items.top; ++it)
            if (!expand(doc,yaml_document_get_node(doc,*it),stack)) return false;
        stack.remove(node);
    } else if (node->type == YAML_MAPPING_NODE) {
        stack.insert(node);
        for (auto it=node->data.mapping.pairs.start; it!=node->data.mapping.pairs.top; ++it)
            if (!expand(doc,yaml_document_get_node(doc,it->value),stack)) return false;
        stack.remove(node);
    }
    return true;
}

Index clone(yaml_document_t *out, yaml_document_t *in, Index id) {
    const auto n=yaml_document_get_node(in,id);
    if (!n) return 0;
    if (n->type==YAML_SCALAR_NODE)
        return yaml_document_add_scalar(out,n->tag,n->data.scalar.value,n->data.scalar.length,n->data.scalar.style);
    if (n->type==YAML_SEQUENCE_NODE) {
        const auto dest=yaml_document_add_sequence(out,n->tag,n->data.sequence.style);
        if (!dest) return 0;
        for (auto it=n->data.sequence.items.start;it!=n->data.sequence.items.top;++it) {
            auto child=clone(out,in,*it);
            if (!child || !yaml_document_append_sequence_item(out,dest,child)) return 0;
        }
        return dest;
    }
    const auto dest=yaml_document_add_mapping(out,n->tag,n->data.mapping.style);
    if (!dest) return 0;
    for (auto it=n->data.mapping.pairs.start;it!=n->data.mapping.pairs.top;++it) {
        auto key=clone(out,in,it->key), value=clone(out,in,it->value);
        if (!key || !value || !yaml_document_append_mapping_pair(out,dest,key,value)) return 0;
    }
    return dest;
}
int appendBytes(void *context, unsigned char *buffer, size_t size) {
    auto bytes=static_cast<QByteArray*>(context);
    if (size > size_t(4 * Profile::MaxBytes - bytes->size())) return 0;
    bytes->append(reinterpret_cast<const char *>(buffer),int(size));
    return 1;
}

QString scalar(const yaml_node_t *node) {
    if (!node || node->type != YAML_SCALAR_NODE) return {};
    return QString::fromUtf8(reinterpret_cast<const char *>(node->data.scalar.value), int(node->data.scalar.length));
}
}

QMap<QString,QString> Profile::metadata(const QByteArray &input) {
    QMap<QString,QString> result;
    if (input.isEmpty() || input.size()>MaxBytes || !bounded(input)) return result;
    Parser parser;
    if (!parser.valid) return result;
    parser.input(input);
    Document doc;
    if (!doc.load(parser)) return result;
    auto root=yaml_document_get_root_node(&doc.d);
    if (!root || root->type!=YAML_MAPPING_NODE) return result;
    QSet<QString> wanted{"profile-title","profile-update-interval","subscription-userinfo","profile-web-page-url"};
    for (auto it=root->data.mapping.pairs.start;it!=root->data.mapping.pairs.top;++it) {
        const auto key=keyName(yaml_document_get_node(&doc.d,it->key));
        if (!wanted.contains(key)) continue;
        const auto value=scalar(yaml_document_get_node(&doc.d,it->value));
        if (!value.isEmpty() && value.size()<=4096) result.insert(key,value);
    }
    return result;
}

bool Profile::render(const QByteArray &input, const QJsonObject &base, QByteArray &output) {
    output.clear();
    if (input.isEmpty() || input.size()>MaxBytes || !bounded(input)) return false;
    Parser parser, baseParser;
    if (!parser.valid || !baseParser.valid) return false;
    const auto trusted=QJsonDocument(base).toJson(QJsonDocument::Compact);
    parser.input(input); baseParser.input(trusted);
    Document doc, defaults, result;
    if (!doc.load(parser) || !defaults.load(baseParser)) return false;
    auto root=yaml_document_get_root_node(&doc.d);
    auto fixed=yaml_document_get_root_node(&defaults.d);
    if (!root || root->type!=YAML_MAPPING_NODE || !fixed || fixed->type!=YAML_MAPPING_NODE) return false;
    if (!check(&doc.d,root)) return false;
    QSet<const yaml_node_t*> stack;
    if (!expand(&doc.d,root,stack)) return false;
    result.owned=yaml_document_initialize(&result.d,nullptr,nullptr,nullptr,1,1);
    if (!result.owned || !yaml_document_add_mapping(&result.d,nullptr,YAML_BLOCK_MAPPING_STYLE)) return false;
    const QSet<QString> supported{"proxies","proxy-groups","rules"};
    QSet<QString> imported;
    for (auto it=root->data.mapping.pairs.start;it!=root->data.mapping.pairs.top;++it) {
        auto key=keyName(yaml_document_get_node(&doc.d,it->key));
        if (key=="proxy-providers" || key=="rule-providers") return false; // Managed providers are a separate path.
        if (!supported.contains(key) || (base.contains(key) && key!="rules")) continue;
        imported.insert(key);
        auto value=yaml_document_get_node(&doc.d,it->value);
        if (!value || value->type!=YAML_SEQUENCE_NODE) return false;
        auto k=clone(&result.d,&doc.d,it->key), v=clone(&result.d,&doc.d,it->value);
        if (!k || !v || !yaml_document_append_mapping_pair(&result.d,1,k,v)) return false;
    }
    if (imported.isEmpty() && root->data.mapping.pairs.start!=root->data.mapping.pairs.top) return false;
    for (auto it=fixed->data.mapping.pairs.start;it!=fixed->data.mapping.pairs.top;++it) {
        if (imported.contains(keyName(yaml_document_get_node(&defaults.d,it->key)))) continue;
        auto k=clone(&result.d,&defaults.d,it->key), v=clone(&result.d,&defaults.d,it->value);
        if (!k || !v || !yaml_document_append_mapping_pair(&result.d,1,k,v)) return false;
    }
    yaml_emitter_t emitter;
    if (!yaml_emitter_initialize(&emitter)) return false;
    yaml_emitter_set_output(&emitter,appendBytes,&output);
    yaml_emitter_set_unicode(&emitter,1);
    result.owned=false; // yaml_emitter_dump consumes the document even on error.
    const bool ok=yaml_emitter_dump(&emitter,&result.d) && yaml_emitter_flush(&emitter);
    yaml_emitter_delete(&emitter);
    if (!ok) output.clear();
    return ok;
}
