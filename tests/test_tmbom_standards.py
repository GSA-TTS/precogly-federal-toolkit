from precogly_toolkit.tmbom_standards import project_nist_standard, requirement_ref


def test_requirement_ref_canonicalizes_parent_and_enhancement_ids():
    assert requirement_ref("ac-02") == "requirement-nist-800-53-r5-ac-2"
    assert requirement_ref("AC-02.01") == "requirement-nist-800-53-r5-ac-2-1"


def test_projection_preserves_unrelated_definitions_and_satisfies_refs():
    document = {
        "definitions": {
            "standards": [{"bom-ref": "standard-other", "name": "Other"}],
            "requirements": [{"bom-ref": "engineering-requirement"}],
        },
        "controls": [
            {
                "properties": [{"name": "ctrl:id", "value": "AC-02.01"}],
                "satisfies": [
                    "engineering-requirement",
                    {"framework": "nist-800-53-r5", "reference": "AC-2(1)"},
                ],
            }
        ],
    }

    project_nist_standard(document)

    assert document["definitions"]["requirements"] == [
        {"bom-ref": "engineering-requirement"}
    ]
    assert document["definitions"]["standards"][0] == {
        "bom-ref": "standard-other",
        "name": "Other",
    }
    assert document["controls"][0]["satisfies"] == [
        "engineering-requirement",
        "requirement-nist-800-53-r5-ac-2-1",
    ]


def test_projection_is_idempotent():
    document = {
        "controls": [
            {
                "properties": [{"name": "ctrl:id", "value": "AC-2"}],
                "satisfies": [{"framework": "nist-800-53-r5", "reference": "AC-2"}],
            }
        ]
    }

    project_nist_standard(document)
    project_nist_standard(document)

    assert len(document["definitions"]["standards"]) == 1
    assert len(document["definitions"]["standards"][0]["requirements"]) == 1
    assert document["controls"][0]["satisfies"] == ["requirement-nist-800-53-r5-ac-2"]
