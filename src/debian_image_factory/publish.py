"""Publishing built artifacts and their records to targets (DESIGN 7.4, 8.2). This release writes `dir://`,
`oci://` and `github-release://`.

With `--sign` each record is signed (sign.py, DESIGN 8.3) as it is merged into a target, unless the target
already holds that record's payload.

A `dir://` target is a plain directory: each artifact keeps its name, and its records live beside it
in `<digest>.intoto.jsonl`. Publishing the same artifact again adds only the record lines the target
does not hold yet, so test results attached later (or by someone else) are never lost, and nothing
already published is rewritten. Artifacts are copied under a temporary name and renamed into place,
so a reader never sees half a file. A `dir://` target takes files only.

An installer in two stages (DESIGN 8.1) whose `remote` is the target's own repository also gets its stage 2 where
stage 1 will look for it: the asset `stage2.squashfs` of the release `stage2-<first 16 hex of its sha256>`. Records are
signed first, so a failed signature leaves nothing public; then stage 2 is written, then the kit, so a published kit
never names a stage 2 that is not there. A run that stops between the two leaves a stage 2 no kit names yet, which
the next run finds already there.

An `oci://` target takes OCI image layouts (`<name>.oci/` directories) only. Each is pushed with
`push_layout`, which knows nothing about the factory: blobs the registry lacks, the manifest by digest,
the tags it is given, then each record (a line of `<manifest digest>.intoto.jsonl`, byte for byte) as
a referrer of the manifest. A record the registry already holds, found by the digest of its envelope,
is skipped, so publishing again adds only what is new.

A `github-release://` target takes files only, as a `dir://` target does, with the release's assets as
its files: the release is created when the tag has none, a file is uploaded unless an asset of that name
already holds the same bytes (a different digest fails, naming both, and nothing is overwritten), and the
records asset `<digest>.intoto.jsonl` is merged as a directory's is. An asset is uploaded as
`<name>.partial-<token>`, checked and renamed (`github.store_asset`), so an interrupted upload never
leaves half of a file under its real name; the records asset goes last, after its artifact is in place, and
a leftover `.partial-` asset from an earlier run is deleted first.
"""

import hashlib
import io
import os
import secrets
import shutil
import tarfile
import tempfile
import urllib.error
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal, TextIO

from input_lock.identity import HEX64

from . import commands, fileartifacts, github, oci, ocilayout, published, registry, sign, stagetable
from .build import initrd

KIT_EXT: Final = "tar"
STAGE2: Final = "stage2.squashfs"


def sha256_of(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def merged_lines(present: str, new: str) -> str:
    """The records `present` holds, followed by every line of `new` it does not hold yet, in order."""
    held = [line for line in present.splitlines() if line.strip()]
    seen = set(held)
    for line in new.splitlines():
        if line.strip() and line not in seen:
            held.append(line)
            seen.add(line)
    return "".join(line + "\n" for line in held)


def write_atomically(path: Path, data: bytes) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".publish-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def copy_atomically(source: Path, path: Path) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".publish-")
    os.close(fd)
    try:
        shutil.copyfile(source, temp)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def artifacts_in(out_dir: Path) -> list[fileartifacts.FileArtifact]:
    """Every file artifact in a build's output directory: files named as artifacts whose digest matches
    the one in their name (an Incus image's two files by their fingerprint) and that have a records file
    beside them."""
    found, rejected = fileartifacts.file_artifacts(out_dir)
    if rejected:
        raise commands.Failed(f"{out_dir / rejected[0].name}: {rejected[0].reason}")
    for one in found:
        if not (out_dir / published.records_name_for(one.digest)).is_file():
            raise commands.Failed(
                f"{out_dir / one.name}: no records file {published.records_name_for(one.digest)} beside it"
            )
    return found


def report_additions(found: sign.Additions, where: str, require: bool, out: TextIO, held: str = "there") -> None:
    """Say what a signed publish left alone: held lines that are no record (a warning each), records the target
    already holds (said), and records it holds unsigned, which stay unsigned: a warning with their count, or a
    failure when `require` (`--require-signed-target`)."""
    for warning in found.ignored:
        print(f"{where}: warning: {warning}", file=out)
    if found.skipped:
        print(f"{where}: {found.skipped} records are already {held} and are not signed again", file=out)
    if found.unsigned_held:
        why = (
            f"{found.unsigned_held} of them are not signed in the target and stay unsigned: a record the target "
            "holds is never rewritten, so only the records this publish adds are signed"
        )
        if require:
            raise commands.Failed(f"{where}: --require-signed-target: {why}")
        print(f"{where}: warning: {why}", file=out)


def signed_additions(
    signer: sign.Signer | None, new: str, present: str, where: str, out: TextIO, require: bool = False
) -> str:
    """The records `new` holds, signed when there is a signer and left out when `present` holds their payload
    already (`sign.to_add`); the text to merge into `present`. What was left out or left unsigned is said."""
    held = present.splitlines()
    labels = [f"{where} line {number}" for number in range(1, len(held) + 1)]
    try:
        found = sign.to_add(signer, [one for one in new.splitlines() if one.strip()], held, labels)
    except sign.SignError as error:
        raise commands.Failed(f"{where}: {error}") from None
    report_additions(found, where, require, out)
    return "".join(one + "\n" for one in found.lines)


def publish_dir(
    out_dir: Path,
    artifacts: Sequence[fileartifacts.FileArtifact],
    target: Path,
    out: TextIO,
    signer: sign.Signer | None = None,
    require_signed: bool = False,
) -> None:
    """Copy `artifacts` of `out_dir` (each of its files) and merge their records into the directory `target`,
    signed when there is a `signer`."""
    target.mkdir(parents=True, exist_ok=True)
    for artifact in artifacts:
        states: list[str] = []
        for path in artifact.files:
            destination = target / path.name
            if destination.is_file() and sha256_of(destination) == sha256_of(path):
                states.append("already there")
            else:
                copy_atomically(path, destination)
                states.append("copied")
        state = "already there" if set(states) == {"already there"} else "copied"
        records_name = published.records_name_for(artifact.digest)
        held = target / records_name
        present = held.read_text(encoding="utf-8") if held.is_file() else ""
        fresh = (out_dir / records_name).read_text(encoding="utf-8")
        new = signed_additions(signer, fresh, present, str(target), out, require_signed)
        merged = merged_lines(present, new)
        added = len(merged.splitlines()) - len([line for line in present.splitlines() if line.strip()])
        if merged != present:
            write_atomically(held, merged.encode("utf-8"))
        print(f"{target}: {artifact.name} {state}, {added} record lines added", file=out)


# ---- github-release:// -------------------------------------------------------------------------


def release_conflicts(
    client: github.Client,
    out_dir: Path,
    artifacts: Sequence[fileartifacts.FileArtifact],
    held: Mapping[str, github.Asset],
) -> None:
    """Fail when a release asset has the name of a file to publish but other bytes. Nothing has been
    written when this runs, so the release is left as it was."""
    for artifact in artifacts:
        for path in artifact.files:
            asset = held.get(path.name)
            if asset is None:
                continue
            theirs, ours = github.asset_sha256(client, asset), sha256_of(path)
            if theirs != ours:
                raise commands.Failed(
                    f"{client.name}: the asset {path.name} holds sha256 {theirs}, but {out_dir / path.name} "
                    f"is sha256 {ours}; nothing was overwritten"
                )


@dataclass(frozen=True, slots=True)
class RemoteStage:
    """The second stage of a kit that names a `github:` remote."""

    kit: Path
    sha256: str
    target: published.ReleaseTarget
    """Where stage 1 looks for it."""


def remote_stage(artifact: fileartifacts.FileArtifact) -> RemoteStage | None:
    """The stage 2 an artifact's stage 1 fetches from a release, None for every other artifact."""
    if artifact.parts.ext != KIT_EXT:
        return None
    path = artifact.files[0]
    try:
        described = initrd.read_kit(str(path))
    except (initrd.InitrdError, tarfile.TarError, OSError):
        return None  # not a kit this release reads: published as the file it is, as before
    stages, files = described.get("stages"), described.get("files")
    if not isinstance(stages, dict) or not isinstance(files, dict):
        return None
    remote = stages.get("remote")
    repository = stagetable.github_repository(remote if isinstance(remote, str) else None)
    if repository is None:
        return None
    sha256 = str(files["stage2.squashfs"]["sha256"])  # read_kit compared it with the bytes
    return RemoteStage(path, sha256, published.ReleaseTarget(*repository, stagetable.stage2_tag(sha256)))


def same_repository(one: published.ReleaseTarget, other: published.ReleaseTarget) -> bool:
    return (one.owner.lower(), one.repo.lower()) == (other.owner.lower(), other.repo.lower())


@dataclass(slots=True)
class StagePlan:
    """What publishing one stage 2 will do, as far as the release said when it was looked at."""

    stage: RemoteStage
    client: github.Client
    release: github.Release | None
    held: dict[str, github.Asset]
    there: bool


def plan_stage(stage: RemoteStage, target: published.ReleaseTarget, out: TextIO) -> StagePlan | None:
    """Look at where stage 1 looks for stage 2 and write nothing: None when that is not the repository published
    to (where it is expected is said), else what is to be done. An asset that is there with other bytes fails."""
    where = f"github-release://{stage.target.owner}/{stage.target.repo}@{stage.target.tag}"
    if not same_repository(stage.target, target):
        print(f"{stage.kit.name}: its stage 2 is fetched from {where}, which is not this target", file=out)
        return None
    client = github.connect(stage.target)
    release = github.release_by_tag(client)
    held = {one["name"]: one for one in github.list_assets(client, release)} if release else {}
    if STAGE2 not in held:
        return StagePlan(stage, client, release, held, False)
    theirs = github.asset_sha256(client, held[STAGE2])
    if theirs != stage.sha256:
        raise commands.Failed(
            f"{client.name}: the asset {STAGE2} holds sha256 {theirs}, the kit's is {stage.sha256}; "
            "nothing was overwritten"
        )
    return StagePlan(stage, client, release, held, True)


def publish_stage(plan: StagePlan, out: TextIO) -> None:
    """Put stage 2 where `plan_stage` looked. One that is there is left alone, so a run again is harmless."""
    client, stage = plan.client, plan.stage
    if plan.there:
        print(f"{client.name}: {STAGE2} already there", file=out)
        return
    release = plan.release if plan.release is not None else github.create_release(client, latest=False)
    remove_partials(client, plan.held, out)
    with tempfile.TemporaryDirectory(prefix="debian-image-factory-publish-") as scratch:
        source = Path(scratch) / STAGE2
        with tarfile.open(stage.kit, mode="r:") as archive:
            member = archive.extractfile(STAGE2)
            assert member is not None  # read_kit checked the layout
            with member, source.open("wb") as handle:
                shutil.copyfileobj(member, handle, fileartifacts.CHUNK)
        github.store_asset(client, release, STAGE2, source, secrets.token_hex(8))
    print(f"{client.name}: {STAGE2} uploaded", file=out)


def publish_release(
    out_dir: Path,
    artifacts: Sequence[fileartifacts.FileArtifact],
    target: published.ReleaseTarget,
    out: TextIO,
    signer: sign.Signer | None = None,
    require_signed: bool = False,
) -> None:
    """Upload `artifacts` of `out_dir` (each of its files) to the release `target`, create the release
    when the tag has none, and merge each artifact's records into its records asset.

    Assets are never overwritten: a file whose name is already an asset is skipped when the digest
    matches, and a different one fails before anything is written. Records are signed, and the stage 2 each
    kit names looked at, before the first upload. Unfinished uploads of an earlier run are deleted before the new
    ones start. The records asset is read, merged
    with `merged_lines` and, when that changed it, deleted and uploaded again (an asset cannot be
    changed in place), so a reader can find it missing for a moment, and two publishers at the same
    moment can lose a line; publishing again restores it."""
    try:
        client = github.connect(target)
        release = github.release_by_tag(client)
        held = {one["name"]: one for one in github.list_assets(client, release)} if release else {}
        release_conflicts(client, out_dir, artifacts, held)
        # Signed before anything is written: a signature that fails leaves nothing public behind, stage 2 included.
        prepared = [
            prepare_records(client, held, artifact.digest, out_dir, signer, out, require_signed)
            for artifact in artifacts
        ]
        plans = [
            plan_stage(one, target, out) if (one := remote_stage(artifact)) is not None else None
            for artifact in artifacts
        ]
        if release is None:
            release = github.create_release(client)
            print(f"{client.name}: release created", file=out)
        remove_partials(client, held, out)
        for artifact, records, plan in zip(artifacts, prepared, plans, strict=True):
            if plan is not None:
                publish_stage(plan, out)  # where the kit's stage 1 looks, before the kit is there
            states: list[str] = []
            for path in artifact.files:
                if path.name in held:
                    states.append("already there")
                else:
                    held[path.name] = github.store_asset(client, release, path.name, path, secrets.token_hex(8))
                    states.append("uploaded")
            state = "already there" if set(states) == {"already there"} else "uploaded"
            added = store_records(client, release, held, records)
            print(f"{client.name}: {artifact.name} {state}, {added} record lines added", file=out)
    except github.AlreadyExistsError as error:
        raise commands.Failed(f"{error}; nothing was overwritten") from None
    except github.GitHubError as error:
        raise commands.Failed(str(error)) from None
    except OSError as error:
        raise commands.Failed(f"{target}: {describe(error)}") from None


def remove_partials(client: github.Client, held: dict[str, github.Asset], out: TextIO) -> None:
    """Delete the unfinished uploads (`<name>.partial-<token>`) an earlier publish left on the release.
    Publishers of one release must not run at the same moment, which the records merge already asks."""
    for name in sorted(held):
        if published.partial_of(name) is not None:
            github.delete_asset(client, held.pop(name))
            print(f"{client.name}: {name} is an unfinished upload of an earlier run, deleted", file=out)


@dataclass(frozen=True, slots=True)
class Records:
    """An artifact's records as the release's records asset is to be: what it holds and what it will hold."""

    name: str
    present: str
    merged: str


def prepare_records(
    client: github.Client,
    held: Mapping[str, github.Asset],
    digest: str,
    out_dir: Path,
    signer: sign.Signer | None = None,
    out: TextIO | None = None,
    require_signed: bool = False,
) -> Records:
    """The records file of `out_dir` for `digest` merged (and signed) into the release's records asset as it is
    now. Nothing is written."""
    name = published.records_name_for(digest)
    new = (out_dir / name).read_text(encoding="utf-8")
    present = ""
    if name in held:
        try:
            present = github.read_asset(client, held[name]).decode("utf-8")
        except UnicodeDecodeError:
            raise commands.Failed(f"{client.name}: the records asset {name} is not UTF-8") from None
    new = signed_additions(signer, new, present, client.name, out or io.StringIO(), require_signed)
    return Records(name, present, merged_lines(present, new))


def store_records(
    client: github.Client, release: github.Release, held: dict[str, github.Asset], records: Records
) -> int:
    """Write the records asset `prepare_records` made, when it changed; the number of lines added. `held`
    follows the release's assets."""
    if records.merged == records.present:
        return 0
    if records.name in held:
        github.delete_asset(client, held.pop(records.name))
    with tempfile.TemporaryDirectory(prefix="debian-image-factory-publish-") as scratch:
        source = Path(scratch) / records.name
        source.write_bytes(records.merged.encode("utf-8"))
        held[records.name] = github.store_asset(client, release, records.name, source, secrets.token_hex(8))
    return len(records.merged.splitlines()) - len([line for line in records.present.splitlines() if line.strip()])


# ---- oci:// ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PushReport:
    """What `push_layout` did: the image's manifest digest (hex), whether anything was pushed for the
    image itself (blobs, manifest or a tag) or it was all there, how many blobs went up, the records
    attached now and the ones already attached, and how the registry lists referrers."""

    digest: str
    state: Literal["pushed", "already there"]
    blobs_pushed: int
    records_added: int
    records_present: int
    via: Literal["api", "tag"]


def envelope_predicate(envelope: bytes) -> str:
    """The predicate type of the in-toto statement in a DSSE envelope (the referrer's annotation)."""
    try:
        return published.parse_envelope(envelope.decode("utf-8")).predicate_type
    except (UnicodeDecodeError, published.RecordsError) as error:
        raise oci.OciError(f"a record is not a DSSE envelope of an in-toto statement: {error}") from None


def ensure_blob(client: registry.Client, digest: str, size: int, source: bytes | Path, known: set[str]) -> int:
    """Upload a blob unless the registry has it (or this run just put it); 1 when it was uploaded."""
    if digest in known or registry.blob_exists(client, digest):
        known.add(digest)
        return 0
    registry.put_blob(client, digest, size, source)
    known.add(digest)
    return 1


def attach_to_tag(client: registry.Client, subject: str, referrer: oci.Descriptor) -> None:
    """The tag schema (DESIGN 8.2): add `referrer` to the index tagged `sha256-<subject>`. One
    read-modify-write, the tag read right before it is written; the caller attaches one record at a time."""
    present = registry.tag_index(client, subject)
    merged = oci.merged_referrers(present, referrer)
    if merged != present:
        registry.put_manifest(client, oci.referrers_tag(subject), merged, oci.INDEX)


def attach_time(start: datetime, position: int) -> str:
    """The oci.CREATED of the record attached `position`th (from 0) in a push that started at `start`:
    one microsecond apart, so records attached in one push read back in the order they were given."""
    return (start + timedelta(microseconds=position)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def push_layout(
    client: registry.Client,
    layout: ocilayout.Layout,
    tags: Sequence[str],
    envelopes: Sequence[bytes],
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> PushReport:
    """Push the image `layout` holds to the client's repository, tag it, and attach `envelopes` (DSSE
    envelopes, the exact bytes of each record) as referrers of its manifest.

    Blobs the registry has are skipped, and so is everything for an image whose manifest is already
    there. The manifest goes by digest first; each tag in `tags` is then pointed at it (moved when it
    named another manifest). A record whose envelope digest is already attached, listed by the referrers
    API or by the tag index, is skipped. A manifest PUT that answers `OCI-Subject` is indexed by the
    registry; otherwise the referrers tag is updated. Nothing here reads the image's annotations or
    records: the layout is any single-image OCI layout, a `docker save` of the builder image included."""
    digest = layout.descriptor.digest
    known: set[str] = set()
    pushed = 0
    present = registry.manifest_digest(client, f"sha256:{digest}") == digest
    changed = not present
    if not present:
        pushed += ensure_blob(
            client, layout.manifest.config.digest, layout.manifest.config.size, layout.config_bytes, known
        )
        for descriptor, path in zip(layout.manifest.layers, layout.layers, strict=True):
            pushed += ensure_blob(client, descriptor.digest, descriptor.size, path, known)
        registry.put_manifest(client, f"sha256:{digest}", layout.manifest_bytes, layout.descriptor.media_type)
    for tag in tags:
        if registry.manifest_digest(client, tag) != digest:
            registry.put_manifest(client, tag, layout.manifest_bytes, layout.descriptor.media_type)
            changed = True
    held = registry.referrers_of(client, digest)
    attached = {one.envelope.digest for one in held.attached}
    subject = layout.descriptor
    added = skipped = 0
    start = now()
    for envelope in envelopes:
        envelope_digest = oci.sha256_hex(envelope)
        if envelope_digest in attached:
            skipped += 1
            continue
        manifest_bytes, blob = oci.referrer_manifest(
            envelope, envelope_predicate(envelope), subject, attach_time(start, added)
        )
        pushed += ensure_blob(client, blob.digest, blob.size, envelope, known)
        pushed += ensure_blob(client, oci.EMPTY_DIGEST, len(oci.EMPTY_BLOB), oci.EMPTY_BLOB, known)
        sent = registry.put_manifest(client, f"sha256:{oci.sha256_hex(manifest_bytes)}", manifest_bytes, oci.MANIFEST)
        if sent.subject is None:
            attach_to_tag(client, digest, oci.referrer_descriptor(manifest_bytes))
        attached.add(envelope_digest)
        added += 1
    return PushReport(digest, "pushed" if changed else "already there", pushed, added, skipped, held.via)


def layouts_in(out_dir: Path) -> list[Path]:
    """Every OCI image layout in a build's output directory: the directories named as artifacts with
    the `.oci` extension."""
    found: list[Path] = []
    for path in sorted(out_dir.iterdir()):
        name = published.parse_artifact_name(path.name)
        if name is not None and name.ext == oci.LAYOUT_EXT and path.is_dir():
            found.append(path)
    return found


def checked_layout(out_dir: Path, path: Path) -> tuple[ocilayout.Layout, str, list[bytes]]:
    """A layout of `out_dir` ready to push: read and checked, with its identity (the manifest's
    annotation, which its provenance must name too) and its records, one per line, as exact bytes."""
    name = published.parse_artifact_name(path.name)
    assert name is not None  # layouts_in only returns named layouts
    try:
        layout = ocilayout.read_layout(path)
    except (oci.OciError, OSError) as error:
        raise commands.Failed(f"{path}: {error}") from None
    digest = layout.descriptor.digest
    if not digest.startswith(name.digest12):
        raise commands.Failed(f"{path}: its manifest digest {digest} does not match the digest in its name")
    identity = layout.manifest.annotations.get(oci.IDENTITY, "")
    if not HEX64.fullmatch(identity) or not identity.startswith(name.identity16):
        raise commands.Failed(f"{path}: its manifest has no identity annotation that matches the identity in its name")
    records = out_dir / published.records_name_for(digest)
    if not records.is_file():
        raise commands.Failed(f"{path}: no records file {records.name} beside it")
    data = records.read_bytes()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise commands.Failed(f"{records}: not UTF-8") from None
    checked = published.artifact_from_records(path.name, digest, name.image, identity, text)
    if isinstance(checked, published.Rejected):
        raise commands.Failed(f"{path}: {checked.reason}")
    lines = [line for line in data.split(b"\n") if line.strip()]
    for number, line in enumerate(lines, start=1):
        if all(subject.sha256 != digest for subject in published.parse_envelope(line.decode("utf-8")).subjects):
            raise commands.Failed(f"{records}: record {number} is not about this image (sha256:{digest})")
    return layout, identity, lines


def describe(error: OSError) -> str:
    if isinstance(error, urllib.error.URLError):
        return str(error.reason)
    return error.strerror or str(error)


def signed_for_registry(
    client: registry.Client,
    digest: str,
    lines: Sequence[bytes],
    signer: sign.Signer,
    out: TextIO,
    require_signed: bool = False,
) -> list[bytes]:
    """`lines` signed, minus the records the image `digest` already has attached in the repository."""
    held: list[str] = []
    labels: list[str] = []
    for one in registry.referrers_of(client, digest).attached:
        envelopes, problems = registry.fetch_envelopes(client, [one])
        for problem in problems:
            print(f"{client.name}: warning: {problem}", file=out)
        for envelope in envelopes:
            held.append(envelope.decode("utf-8", errors="replace"))
            labels.append(f"{client.name} referrer sha256:{one.referrer.digest}")
    try:
        found = sign.to_add(signer, [one.decode("utf-8") for one in lines], held, labels)
    except sign.SignError as error:
        raise commands.Failed(f"{client.name}: {error}") from None
    report_additions(found, client.name, require_signed, out, "attached")
    return [one.encode("utf-8") for one in found.lines]


def publish_oci(
    out_dir: Path,
    target: published.OciTarget,
    layouts: Sequence[Path],
    out: TextIO,
    connect: Callable[[published.OciTarget], registry.Client],
    signer: sign.Signer | None = None,
    require_signed: bool = False,
) -> None:
    """Push every layout of `out_dir` to the repository `target`, tagging each `identity-<identity>`. With a
    `signer` each record is signed first, unless the repository already holds that record."""
    client = connect(target)
    for path in layouts:
        layout, identity, lines = checked_layout(out_dir, path)
        try:
            if signer is not None:
                lines = signed_for_registry(client, layout.descriptor.digest, lines, signer, out, require_signed)
            report = push_layout(client, layout, [oci.identity_tag(identity)], lines)
        except oci.OciError as error:
            raise commands.Failed(f"{path}: {error}") from None
        except OSError as error:
            raise commands.Failed(f"{client.name}: {describe(error)}") from None
        print(f"{client.name}: {path.name} {report.state}, {report.records_added} records added", file=out)


def target_scheme(target: published.Target) -> str:
    return "dir://" if isinstance(target, published.DirTarget) else "github-release://"


def image_of(name: str) -> str:
    parts = published.parse_artifact_name(name)
    assert parts is not None  # artifacts_in and layouts_in only return named artifacts
    return parts.image


def selected(
    images: Sequence[str], files: Sequence[fileartifacts.FileArtifact], layouts: Sequence[Path]
) -> tuple[list[fileartifacts.FileArtifact], list[Path]]:
    """The artifacts of the images `--image` names, or all of them when it names none. Raises Usage for a
    name that is not an image of this build."""
    if not images:
        return list(files), list(layouts)
    held = sorted({image_of(one.name) for one in files} | {image_of(one.name) for one in layouts})
    for name in images:
        if name not in held:
            raise commands.Usage(f"--image {name}: the build holds no such image (it holds {', '.join(held)})")
    wanted = set(images)
    return [one for one in files if image_of(one.name) in wanted], [
        one for one in layouts if image_of(one.name) in wanted
    ]


def oci_targets_for(
    template: published.TargetTemplate, layouts: Sequence[Path]
) -> list[tuple[published.OciTarget, list[Path]]]:
    """The repositories `layouts` go to for an `oci://` target: the one, or with `{image}` one per image,
    each with its own layouts. Raises Usage when an image's name does not make a valid repository."""
    if not template.per_image:
        assert isinstance(template.target, published.OciTarget)
        return [(template.target, list(layouts))]
    found: list[tuple[published.OciTarget, list[Path]]] = []
    for image in sorted({image_of(one.name) for one in layouts}):
        target = commands.target_for(template, image)
        assert isinstance(target, published.OciTarget)
        found.append((target, [one for one in layouts if image_of(one.name) == image]))
    return found


def publish_command(
    out_dir: Path,
    targets: Sequence[str],
    sign_mode: str,
    out: TextIO,
    connect: Callable[[published.OciTarget], registry.Client] = registry.connect,
    images: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    run: sign.Run = sign.run_process,
    require_signed_target: bool = False,
) -> int:
    try:
        signer = sign.prepare(sign.parse_mode(sign_mode), os.environ if env is None else env, run)
    except sign.UsageError as error:
        raise commands.Usage(str(error)) from None
    except sign.SignError as error:
        raise commands.Failed(str(error)) from None
    if require_signed_target and signer is None:
        raise commands.Usage("--require-signed-target needs --sign keyless or --sign key:<key>")
    if not targets:
        raise commands.Usage("publish needs at least one --to TARGET")
    destinations = commands.parse_targets(targets)
    if not out_dir.is_dir():
        raise commands.Failed(f"{out_dir}: no such directory (build writes it)")
    files, layouts = selected(images, artifacts_in(out_dir), layouts_in(out_dir))
    if not files and not layouts:
        raise commands.Failed(f"{out_dir}: no artifacts to publish")
    routes = [
        (one.target, oci_targets_for(one, layouts) if isinstance(one.target, published.OciTarget) else [])
        for one in destinations
    ]
    for one, _ in routes:  # every target is checked before anything is written
        if isinstance(one, published.DirTarget | published.ReleaseTarget) and not files:
            raise commands.Failed(
                f"{out_dir}: holds OCI images only ({', '.join(p.name for p in layouts)}); "
                f"they publish to oci:// targets, a {target_scheme(one)} target takes files"
            )
        if isinstance(one, published.OciTarget) and not layouts:
            raise commands.Failed(
                f"{out_dir}: holds files only ({', '.join(artifact.name for artifact in files)}); "
                "oci:// targets take OCI images, publish these to dir:// or github-release://"
            )
    for one, repositories in routes:
        if isinstance(one, published.DirTarget):
            for path in layouts:
                print(f"{one.path}: {path.name} not published here, OCI images publish to oci:// targets", file=out)
            publish_dir(out_dir, files, Path(one.path), out, signer, require_signed_target)
        elif isinstance(one, published.OciTarget):
            for artifact in files:
                print(
                    f"{one.registry}/{one.repository}: {artifact.name} not published here, "
                    "files publish to dir:// or github-release://",
                    file=out,
                )
            for repository, group in repositories:
                publish_oci(out_dir, repository, group, out, connect, signer, require_signed_target)
        else:
            for path in layouts:
                print(
                    f"github-release://{one.owner}/{one.repo}@{one.tag}: {path.name} not published here, "
                    "OCI images publish to oci:// targets",
                    file=out,
                )
            publish_release(out_dir, files, one, out, signer, require_signed_target)
    return 0
