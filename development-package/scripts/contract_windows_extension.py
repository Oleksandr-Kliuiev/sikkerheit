"""Optional Windows extensions: evidence and defaults for newly introduced policy members."""
from contract_catalog import OPTIONAL_CHECK_IDS
from contract_security_expansion import evidence as security_evidence, cloud_evidence, parameters


def evidence(obj, nullable, enum, boolean, integer, string, array, time):
    return {
        'WIN-012': obj({'present': boolean, 'enabled': nullable(boolean), 'activated': nullable(boolean),
                        'specVersion': nullable(enum('1.2', '2.0', 'unknown'))}),
        'WIN-013': obj({'rdpEnabled': boolean, 'nlaRequired': nullable(boolean)}),
        'WIN-014': obj({'smb1ServerEnabled': boolean}),
        **security_evidence(obj, integer, enum, boolean, nullable, string, array, time),
    }


def with_defaults(cid, schema):
    if cid not in OPTIONAL_CHECK_IDS:
        return schema

    def value(node):
        if 'default' in node:
            return node['default']
        return {k: value(v) for k, v in node.get('properties', {}).items()
                if k in node.get('required', []) or 'default' in v}
    return {**schema, 'default': value(schema)}


def products(obj, safe_text, enum, array):
    product = obj({'provider': safe_text(120),
                   'productState': enum('on', 'off', 'snoozed', 'expired', 'unknown'),
                   'statusSource': enum('windows_security_center', 'defender'),
                   'rawState': {'type': ['integer', 'null']}},
                  ['provider', 'productState', 'statusSource'])
    product['allOf'] = [{'if': {'properties': {'productState': {'const': 'unknown'}},
                                'required': ['productState']},
                         'then': {'required': ['rawState'], 'properties': {'rawState': {'type': 'integer'}}}}]
    return array(product, 10, description='Больше 10 продуктов: collectionStatus=unavailable, '
                                          'reasonCode=unsupported; список не усекается.')
