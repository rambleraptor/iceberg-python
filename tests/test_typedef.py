# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
from typing import Annotated

import pytest
from pydantic import Field
from pydantic import ValidationError as PydanticValidationError

from pyiceberg.exceptions import ValidationError
from pyiceberg.typedef import (
    FrozenDict,
    IcebergBaseModel,
    IdIn,
    KeyDefaultDict,
    Record,
    SourceId,
    StringProperties,
)


def test_setitem_frozendict() -> None:
    d = FrozenDict(foo=1, bar=2)
    with pytest.raises(AttributeError):
        d["foo"] = 3


def test_update_frozendict() -> None:
    d = FrozenDict(foo=1, bar=2)
    with pytest.raises(AttributeError):
        d.update({"yes": 2})


def test_keydefaultdict() -> None:
    def one(_: int) -> int:
        return 1

    defaultdict = KeyDefaultDict(one)
    assert defaultdict[22] == 1


def test_record_named_args() -> None:
    r = Record(1, "a", True)

    assert r[0] == 1
    assert r[1] == "a"
    assert r[2] is True

    assert repr(r) == "Record[1, a, True]"


def test_source_id_field_type() -> None:
    class Model(IcebergBaseModel):
        source_id: SourceId

    assert Model.model_validate({"source-id": 1}).source_id == 1
    assert Model.model_validate({"source-ids": [2]}).source_id == 2
    assert Model(source_id=3).model_dump() == {"source-id": 3}
    assert Model(source_id=3).model_dump(by_alias=False) == {"source_id": 3}
    # source-id takes precedence when both aliases are present
    assert Model.model_validate({"source-id": 4, "source-ids": [5, 6]}).source_id == 4

    with pytest.raises(PydanticValidationError, match="Empty source-ids is not allowed"):
        Model.model_validate({"source-ids": []})

    with pytest.raises(PydanticValidationError, match="Multi argument transforms are not yet supported"):
        Model.model_validate({"source-ids": [1, 2]})


def test_string_properties_field_type() -> None:
    class Model(IcebergBaseModel):
        properties: StringProperties = Field(default_factory=dict)

    m = Model.model_validate({"properties": {"flag": True, "count": 42, "name": "ok"}})
    assert m.properties == {"flag": "true", "count": "42", "name": "ok"}

    with pytest.raises(PydanticValidationError, match="None type is not a supported value in properties: bad"):
        Model.model_validate({"properties": {"bad": None}})


def test_id_in_validator() -> None:
    class Item(IcebergBaseModel):
        item_id: int

    class Container(IcebergBaseModel):
        items: list[Item] = Field(default_factory=list)
        selected_id: Annotated[int, IdIn("items", attr="item_id", allow=frozenset({0}))] = Field(default=0, validate_default=True)

    assert Container(items=[Item(item_id=1)], selected_id=1).selected_id == 1
    assert Container(items=[], selected_id=0).selected_id == 0

    with pytest.raises(ValidationError, match="selected_id 99 can't be found in items"):
        Container(items=[Item(item_id=1)], selected_id=99)
