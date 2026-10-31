#!/usr/bin/env python3
"""Validate captured synthetic management exchanges against the current closed OpenAPI schemas."""
import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012


def validate(path: Path) -> dict:
    root = Path(__file__).resolve().parents[2]
    specification = json.loads((root / 'development-package/specs/openapi.json').read_text())
    evidence = json.loads(path.read_text())
    if evidence.get('syntheticOnly') is not True or evidence.get('errors'):
        raise ValueError('Only a completed synthetic UI run can be validated')
    uri = 'urn:sikkerheit:external-portal-qa'
    registry = Registry().with_resource(uri, Resource.from_contents(specification, default_specification=DRAFT202012))
    errors, requests, responses = [], 0, 0
    creates = {'assets': 'ExternalAssetCreate', 'profiles': 'ExternalProfileCreate', 'scopes': 'ExternalScopeCreate',
               'runs': 'ExternalRunCreate', 'managed-runs': 'ExternalRunCreate', 'schedules': 'ExternalScheduleCreate'}

    def check(component: str, value, index: int, kind: str):
        if component not in specification['components']['schemas']:
            raise ValueError('Unknown captured component')
        schema = {'$ref': f'{uri}#/components/schemas/{component}'}
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        for error in validator.iter_errors(value):
            errors.append({'exchange': index, 'kind': kind, 'component': component,
                           'path': list(error.absolute_path), 'message': error.message})

    for index, exchange in enumerate(evidence['exchanges']):
        check(exchange['component'], exchange['response'], index, 'response')
        responses += 1
        if exchange['request'] is not None:
            component = 'ExternalReport' if exchange['path'].endswith('/operator-report') else creates.get(exchange['path'])
            if component:
                check(component, exchange['request'], index, 'request')
                requests += 1
    if not responses or not requests:
        raise ValueError('No captured management workflow')
    return {'syntheticOnly': True, 'responses': responses, 'requests': requests, 'errors': errors}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    arguments = parser.parse_args()
    result = validate(arguments.results)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(1 if result['errors'] else 0)
