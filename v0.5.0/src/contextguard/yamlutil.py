"""Safe YAML parsing with duplicate mapping-key rejection."""

from typing import Any

import yaml
from yaml.constructor import ConstructorError


class UniqueSafeLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(
    loader: UniqueSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ConstructorError(
                "while constructing YAML",
                node.start_mark,
                f"duplicate key: {key}",
                key_node.start_mark,
            )
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def safe_load_unique(data: str | bytes) -> object:
    return yaml.load(data, Loader=UniqueSafeLoader)
