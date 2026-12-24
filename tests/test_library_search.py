"""Search by words and by meaning, with the source of every passage."""

import subprocess
import sys
from pathlib import Path

import pytest

from provenscan.library.catalogue import LibraryError
from provenscan.library.passages import entry_document
from provenscan.library.search import MOST, fuse, keyword_scores, words
from provenscan.library.store import Store
from tests.library_world import DATA, ENTRIES, WordEmbedder, World, document


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def test_a_passage_gives_its_source_version_and_section(world: World) -> None:
    world.store.add([document("guide", "# Tokens\n## Signing\nCheck the signature of tokens.")])
    [found] = world.library.search("signature", project_id="clinic")
    assert (found.document, found.version, found.section) == ("guide", "1", "Tokens > Signing")
    assert found.text == "Check the signature of tokens." and found.kind == "guide"


def test_at_most_five_passages_are_returned(world: World) -> None:
    world.store.add([document(f"g{n}", f"signature number {n}") for n in range(9)])
    assert len(world.library.search("signature", project_id="clinic")) == MOST == 5


def test_words_ignore_case_common_words_and_plurals() -> None:
    assert words("How do I check the Tokens, alg:NONE?") == ["check", "token", "alg", "none"]
    assert words("access is_admin RS256") == ["access", "admin", "rs256"]


def test_rare_words_and_short_texts_score_higher() -> None:
    texts = ["token token", "token jku", "token " + "other " * 40, "nothing"]
    scores, shares = keyword_scores("token jku", texts)
    assert scores[1] == max(scores) and scores[0] > scores[2] > scores[3] == 0
    assert shares[1] == 1 and 0.5 > shares[0] == shares[2] > shares[3] == 0
    assert keyword_scores("token", [""]) == ([0], [0])


def test_a_weak_match_is_left_out(world: World) -> None:
    world.store.add(
        [document("strong", "signature check"), document("weak", "signature of a poem")]
    )
    best, worst = world.library.search("signature check", project_id="clinic")
    world.approve(least=(best.relevance + worst.relevance) / 2)
    found = world.library.search("signature check", project_id="clinic")
    assert [p.document for p in found] == [best.document] == ["strong"]
    assert world.library.search("bread recipe", project_id="clinic") == []


def test_fusion_rewards_agreement() -> None:
    assert fuse([{0: 1, 1: 2, 2: 3}, {2: 1, 1: 2}]) == [2, 1, 0]
    assert fuse([]) == []


def test_an_empty_question_finds_nothing(world: World) -> None:
    world.store.add([document("guide", "text")])
    for query in ("", "  ", "what is the", "?!"):
        assert world.library.search(query, project_id="clinic") == []


def test_entries_are_found_only_while_that_version_is_approved(world: World) -> None:
    world.share_entries()
    question = "public key as the HS256 secret"
    assert world.library.search(question, project_id="clinic") == []
    world.approve("JWT-02")
    assert {p.document for p in world.library.search(question, project_id="clinic")} == {"JWT-02"}
    changed = ENTRIES[0].model_copy(update={"id": "JWT-02", "version": 1})
    world.store.replace_shared([entry_document(changed)])
    assert world.library.search("record", project_id="clinic") == []


def test_building_again_replaces_shared_text_only(world: World) -> None:
    world.store.add([document("notes", "the clinic signature", "clinic")])
    world.store.replace_shared([document("old", "old signature")])
    world.store.replace_shared([document("new", "new signature")])
    found = world.library.search("signature", project_id="clinic")
    assert {p.document for p in found} == {"new", "notes"}
    with pytest.raises(LibraryError, match="can't be shared"):
        world.store.replace_shared([document("notes", "text", "clinic")])


def test_unchanged_text_isnt_worked_out_again(world: World) -> None:
    first, second = document("one", "blue"), document("two", "green")
    world.store.replace_shared([first])
    asked: list[str] = []
    real = world.embedder.documents
    world.embedder.documents = lambda texts: (asked.extend(texts), real(texts))[1]
    world.store.replace_shared([second, first])
    assert asked == ["two: two\ngreen"]
    assert world.library.search("blue", project_id="clinic")[0].document == "one"


def test_a_new_version_of_a_document_replaces_the_old_one(world: World) -> None:
    world.store.add([document("notes", "blue signature", "clinic")])
    world.store.add([document("notes", "green signature", "clinic")])
    [found] = world.library.search("signature", project_id="clinic")
    assert found.text == "green signature"


def test_another_search_model_cant_use_the_same_file(world: World) -> None:
    other = WordEmbedder()
    other.name = "other"
    with pytest.raises(LibraryError, match="another search model"):
        Store(world.path, other)


def test_the_gateway_command_doesnt_load_the_search_or_site_packages() -> None:
    code = (
        "import sys, provenscan.cli as c; c.main(['library', '--data', sys.argv[1], 'check']);"
        "slow = ('numpy', 'torch', 'sentence_transformers', 'jinja2');"
        "sys.exit(any(m in sys.modules for m in slow))"
    )
    assert (
        subprocess.run([sys.executable, "-c", code, str(DATA)], capture_output=True).returncode == 0
    )
