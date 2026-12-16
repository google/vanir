# Copyright 2023 Google LLC
#
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file or at
# https://developers.google.com/open-source/licenses/bsd

"""Manages flags common for Vanir Detector offerings.

This module is to manage flags that are commonly used by Detector offerings
such as Detector Runner. Note that this module is not for the Scanners so
scanner implementations, utilities or any other underlying modules should
neither import this module nor directly use the flag values.
"""

import datetime
import re
from typing import Optional, Sequence

from absl import flags
import dateutil.relativedelta
from vanir import vulnerability_manager
from vanir import vulnerability_overwriter
from vanir.scanners import scanner_base
from vanir.scanners import target_selection_strategy


_VULN_ID_IGNORE_LIST = flags.DEFINE_list(
    'vuln_id_ignore_list', [], 'Comma-separated list of vulnerability IDs or '
    'aliases to exclude from scanning. '
    'E.g., \'--vuln_id_ignore_list=ASB-A-1234,CVE-2020-1234\''
)

_VULN_ID_ALLOWED_PREFIX = flags.DEFINE_list(
    'vuln_id_allowed_prefix',
    None,
    'Comma-separated list of vulnerability ID or alias prefixes to include'
    ' from scanning. All other vulnerabilities will be excluded. E.g., '
    '\'--vuln_id_allowed_prefix=ASB-A-,PUB-A-\' for limiting the scanning to'
    'Android Security Bulletin and Pixel Security Bulletin vulnerabilities.',
)

_SIGNATURE_IDS = flags.DEFINE_list(
    'signature_ids',
    [],
    'Comma-separated list of signature IDs to limit '
    'scanning to. If specified, only signatures with these IDs will be used.',
)


_VULN_IDS = flags.DEFINE_list(
    'vuln_ids',
    [],
    'Comma-separated list of vulnerability IDs or aliases to limit scanning '
    'to. If specified, only vulnerabilities with these IDs or aliases will '
    'be used.',
)


_ANDROID_MIN_SEVERITY_LEVEL = flags.DEFINE_enum(
    'android_min_severity_level',
    None, [level.name for level in vulnerability_manager.AndroidSeverityLevel],
    'The minimum severity level of vulnerabilities to be tested. Android '
    'vulnerabilities with the severity level lower than this will be excluded. '
    'Vulnerabilities under other than Android ecosystem will not be affected.',
    case_sensitive=False
)


_ANDROID_SPL = flags.DEFINE_string(
    'android_spl', None, 'The Security Patch Level (SPL) for the scanning. '
    'Vulnerabilities with SPL after this value will be excluded. The SPL '
    'format should be YYYY-MM-DD. E.g., \'--android_spl=2020-01-05\'.'
)

_ANDROID_SPL_RELATIVE_MONTHS = flags.DEFINE_integer(
    'android_spl_relative_months',
    None,
    'Alternative way to specify the Security Patch Level (SPL) for scanning.'
    " Vulnerabilities with SPL after today's date plus this number of months"
    ' will be excluded. Example: --android_spl_relative_months=1 will exclude'
    ' vulnerabilities with SPL after next month. The offset can be negative.'
    ' Mutually exclusive with --android_spl and --android_spl_relative_days.',
)

_ANDROID_SPL_RELATIVE_DAYS = flags.DEFINE_integer(
    'android_spl_relative_days',
    None,
    'Alternative way to specify the Security Patch Level (SPL) for scanning.'
    " Vulnerabilities with SPL after today's date plus this number of days"
    ' will be excluded. Example: --android_spl_relative_days=15 will exclude'
    ' vulnerabilities with SPL after 15 days from today. The offset can be'
    ' negative. Mutually exclusive with --android_spl and'
    ' --android_spl_relative_months.',
)

_ANDROID_SPL_ALIGN_TO_QUARTER = flags.DEFINE_bool(
    'android_spl_align_to_quarter',
    False,
    'If True, the effective SPL date, after any relative month offset, will be'
    ' aligned to the most recent quarter start (Mar, Jun, Sep, Dec).',
)

_SIGN_TARGET_PATH_FILTER = flags.DEFINE_multi_string(
    'sign_target_path_filter', [], 'Regex string of a target file path '
    'pattern. Any vulnerability signature with target files that match this '
    'pattern will be excluded from scanning. Note that the pattern should '
    'fully match to work. When this flag is used multiple times, any '
    'signature that matches any of the regex will be excluded. E.g., '
    '\'--sign_target_path_filter=drivers/nvme/.*\' will filter out '
    'signature having target file drivers/nvme/host/core.c but '
    '\'--sign_target_path_filter=drivers/nvme/\' will not.'
)

_SIGN_TARGET_ARCH = flags.DEFINE_multi_enum(
    'sign_target_arch', [],
    list(vulnerability_manager.Architecture.__members__),
    'Flag to exclude architecture-specific signatures other than the target '
    'architecture. Multiple flags are allowed. E.g., '
    '\'--sign_target_arch=arm --sign_target_arch=arm64\' will exclude '
    'architecture specific signatures other than those for ARM and ARM64.',
    case_sensitive=False
)

_VULNERABILITY_FILE_NAMES = flags.DEFINE_multi_string(
    'vulnerability_file_name', None, 'The name of the OSV vulnerability file '
    'that contains Vanir signatures. If specified, the vulnerability file '
    'content will be used instead of OSV. Can be specified multiple times to '
    'use signatures from multiple files.'
)

_VULNERABILITY_DIRECTORY_NAMES = flags.DEFINE_multi_string(
    'vulnerability_directory_name', None, 'The name of a directory containing '
    'OSV vulnerability files with Vanir signatures (e.g., 2026-01.json, '
    '2026-02.json, 2026-03.json, etc.). All .json files under the directory '
    'are used instead of OSV. Can be specified multiple times and combined '
    'with --vulnerability_file_name.',
)

_TARGET_SELECTION_STRATEGY = flags.DEFINE_enum_class(
    'target_selection_strategy',
    'truncated_path_match',
    target_selection_strategy.Strategy,
    'The target selection strategy defines how Vanir scanners choose files for'
    'analysis. For instance, "all_files" strategy selects all files with '
    'supported extensions as analysis targets; whereas"exact_path_match" '
    'strategy selects only files that exactly match the paths specified in the '
    'signatures. "truncated_path_match" strategy heuristically selects files '
    'potentially affected using the Truncated Path algorithm (please see '
    '|truncated_path| module for details).',
)

_INCLUDE_DEPRECATED_SIGNATURES = flags.DEFINE_bool(
    'include_deprecated_signatures', False,
    'If True, also use signatures that are marked as "deprecated".'
)

_IGNORE_SCAN_PATHS = flags.DEFINE_multi_string(
    'ignore_scan_path',
    None,
    'Any matches in files within this path will be ignored. For example, if '
    "you don't care about files under packages/apps/Bluetooth, specify "
    '--ignore_scan_path=packages/apps/Bluetooth/. Can be specified '
    'multiple times to ignore multiple paths. The path must not be empty.',
)

_PACKAGE_VERSIONS = flags.DEFINE_multi_string(
    'package_version', None,
    'One or more package versions your target code is under (e.g. for Android, '
    'this can be "11", "12L", etc.). When given, signatures that are specific '
    'to those versions will be used; signatures specific to other versions '
    'will be ignored. If not given, no versions-specific signatures will be '
    'used. Note that non-version-specific signatures will always be used '
    '(subjected to other flags). This flag can be specified multiple times.'
)

_OVERWRITE_SPECS = flags.DEFINE_string(
    'overwrite_specs',
    None,
    'Path to a JSON file containing vulnerability overwrite specifications. '
    'This file should contain a JSON array of OverwriteSpec objects, each '
    'defining how to modify specific vulnerabilities. See the '
    'vulnerability_overwriter module for detailed information about the '
    'OverwriteSpec format and examples.',
)

# Placeholder that replaces the value of a sensitive flag.
_REDACTED_FLAG_VALUE = '[REDACTED]'

# Names of the flags that carry secrets. Their values are redacted from the
# command line args recorded in the reports, so any new flag that takes a
# secret must be added here.
_SENSITIVE_FLAGS = frozenset([
    'osv_api_key',
])


def _android_spl_validator(spl: Optional[str]) -> bool:
  if not spl:
    return True
  try:
    datetime.datetime.strptime(spl, vulnerability_manager.SPL_FORMAT)
  except ValueError:
    return False
  return True


def _sign_target_path_filter_validator(
    target_path_patterns: Sequence[str]) -> bool:
  if not target_path_patterns:
    return True
  for pattern in target_path_patterns:
    try:
      re.compile(pattern)
    except re.error:
      return False
  return True


def _ignore_scan_path_validator(
    ignore_scan_paths: Optional[Sequence[str]],
) -> bool:
  if not ignore_scan_paths:
    return True
  # An empty path is a prefix of every file path, so it would ignore the
  # findings in all files.
  return all(ignore_scan_paths)


flags.mark_flags_as_mutual_exclusive([
    _ANDROID_SPL,
    _ANDROID_SPL_RELATIVE_MONTHS,
    _ANDROID_SPL_RELATIVE_DAYS,
])

flags.register_validator(
    'android_spl',
    _android_spl_validator,
    message='--android_spl format must be YYYY-MM-DD.'
)

flags.register_validator(
    'sign_target_path_filter',
    _sign_target_path_filter_validator,
    message='--sign_target_path_filter must be a valid regular expression.',
)

flags.register_validator(
    'ignore_scan_path',
    _ignore_scan_path_validator,
    message=(
        '--ignore_scan_path must not be empty. An empty path matches every'
        ' file, so all findings would be ignored.'
    ),
)


def _floor_to_quarter(
    date: datetime.date, preserve_day: bool = False
) -> datetime.date:
  """Floors the date to the most recent quarter start date.

  Args:
    date: The date to floor.
    preserve_day: If True, the original day of the month is preserved.
      Otherwise, the day is set to 1.

  Returns:
    The floored date.
  """
  y = date.year
  m = date.month
  d = date.day if preserve_day else 1

  if m >= 9:
    return datetime.date(y, 9, d)
  if m >= 6:
    return datetime.date(y, 6, d)
  if m >= 3:
    return datetime.date(y, 3, d)
  return datetime.date(y - 1, 12, d)


def generate_vulnerability_filters_from_flags(
) -> Sequence[vulnerability_manager.VulnerabilityFilter]:
  """Parses vulnerability filter flags for detector and returns filters."""
  vfilters = []
  if _VULN_ID_IGNORE_LIST.value:
    vfilters.append(
        vulnerability_manager.VulnIdIgnoreFilter(_VULN_ID_IGNORE_LIST.value)
    )
  if _VULN_ID_ALLOWED_PREFIX.value:
    vfilters.append(
        vulnerability_manager.VulnIdAllowedPrefixFilter(
            _VULN_ID_ALLOWED_PREFIX.value
        )
    )
  if (_ANDROID_MIN_SEVERITY_LEVEL.value and
      vulnerability_manager.AndroidSeverityLevel[
          _ANDROID_MIN_SEVERITY_LEVEL.value] !=
      vulnerability_manager.AndroidSeverityLevel.LOW):
    vfilters.append(
        vulnerability_manager.AndroidSeverityFilter(
            vulnerability_manager.AndroidSeverityLevel[
                _ANDROID_MIN_SEVERITY_LEVEL.value]))

  spl_date = None
  if _ANDROID_SPL.value:
    spl_date = datetime.datetime.strptime(
        _ANDROID_SPL.value, vulnerability_manager.SPL_FORMAT
    ).date()
  elif _ANDROID_SPL_RELATIVE_MONTHS.present:
    today = datetime.date.today()
    offset = _ANDROID_SPL_RELATIVE_MONTHS.value
    offset_delta = dateutil.relativedelta.relativedelta(months=offset)
    # Convert to datetime for robust addition with relativedelta
    spl_date = today + offset_delta
  elif _ANDROID_SPL_RELATIVE_DAYS.present:
    today = datetime.date.today()
    offset = _ANDROID_SPL_RELATIVE_DAYS.value
    offset_delta = dateutil.relativedelta.relativedelta(days=offset)
    # Convert to datetime for robust addition with relativedelta
    spl_date = today + offset_delta

  if _ANDROID_SPL_ALIGN_TO_QUARTER.value:
    if not spl_date:
      spl_date = datetime.date.today()
    spl_date = _floor_to_quarter(
        spl_date, preserve_day=bool(_ANDROID_SPL.value)
    )

  if spl_date:
    vfilters.append(
        vulnerability_manager.AndroidSplFilter(
            spl_date.strftime(vulnerability_manager.SPL_FORMAT)
        )
    )

  if _SIGN_TARGET_PATH_FILTER.value:
    for path_pattern_str in set(_SIGN_TARGET_PATH_FILTER.value):
      path_pattern = re.compile(path_pattern_str)
      vfilters.append(vulnerability_manager.TargetPathFilter(path_pattern))
  # Note: this doesn't support arch filter without exception.
  if _SIGN_TARGET_ARCH.value:
    allowed_arches = [
        vulnerability_manager.Architecture[arch]
        for arch in _SIGN_TARGET_ARCH.value
    ]
    vfilters.append(vulnerability_manager.ArchitectureFilter(allowed_arches))
  if not _INCLUDE_DEPRECATED_SIGNATURES.value:
    vfilters.append(vulnerability_manager.DeprecatedSignatureFilter())
  if _SIGNATURE_IDS.value:
    vfilters.append(
        vulnerability_manager.SignatureIdFilter(_SIGNATURE_IDS.value)
    )
  if _VULN_IDS.value:
    vfilters.append(vulnerability_manager.VulnIdFilter(_VULN_IDS.value))
  return vfilters


def generate_overwrite_specs_from_flags() -> (
    Sequence[vulnerability_overwriter.OverwriteSpec]
):
  """Parses vulnerability overwriters flags and returns a list of OverwriteSpec."""
  path_to_overwrite_specs = _OVERWRITE_SPECS.value
  if not path_to_overwrite_specs:
    return []
  return vulnerability_overwriter.load_overwrite_specs_from_file(
      path_to_overwrite_specs
  )


def generate_vuln_manager_from_flags(
) -> Optional[vulnerability_manager.VulnerabilityManager]:
  """Create and return vuln manager containing vulns from flags.

  Returns:
    The |VulnerabilityManager| object containing the vulns found in files and
    directories specified in the flags, with the optional filter applied.
    Return None if neither vulnerability_file_name nor
    vulnerability_directory_name flag was set.

  Raises:
    ValueError: if a vulnerability file or directory given in the flags is
      invalid, or if all vulnerabilities are filtered out.
  """
  vulnerability_overwrite_specs = generate_overwrite_specs_from_flags()
  vulnerability_filters = generate_vulnerability_filters_from_flags()

  if (
      not _VULNERABILITY_FILE_NAMES.value
      and not _VULNERABILITY_DIRECTORY_NAMES.value
  ):
    return None

  vuln_managers = []
  for vuln_file_name in _VULNERABILITY_FILE_NAMES.value or []:
    vuln_managers.append(
        vulnerability_manager.generate_from_file(
            vuln_file_name,
            vulnerability_overwrite_specs=vulnerability_overwrite_specs,
        )
    )
  for vuln_directory_name in _VULNERABILITY_DIRECTORY_NAMES.value or []:
    vuln_managers.append(
        vulnerability_manager.generate_from_directory(
            vuln_directory_name,
            vulnerability_overwrite_specs=vulnerability_overwrite_specs,
        )
    )
  manager = vulnerability_manager.generate_from_managers(
      vuln_managers,
      overwrite_older_duplicate=True,
      vulnerability_filters=vulnerability_filters,
  )
  if not manager.vulnerabilities:
    raise ValueError(
        'All vulnerabilities were filtered out. This might be due to '
        'conflicting filter flags.'
    )
  return manager


def generate_finding_filters_from_flags(
) -> Sequence[scanner_base.FindingsFilter]:
  """Parses flags related to finding filters and return the list of filters."""
  filters = []
  if _IGNORE_SCAN_PATHS.value:
    filters.extend(
        scanner_base.PathPrefixFilter(path) for path in _IGNORE_SCAN_PATHS.value
    )
  versions = _PACKAGE_VERSIONS.value if _PACKAGE_VERSIONS.value else []
  filters.append(scanner_base.PackageVersionSpecificSignatureFilter(versions))
  return filters


def redact_sensitive_flag_values(args: Sequence[str]) -> Sequence[str]:
  """Redacts the values of sensitive flags from the given command line args.

  Detector offerings record their command line args in the reports, which may
  be shared with others. This function prevents secrets passed through the
  flags listed in |_SENSITIVE_FLAGS|, such as API keys, from being exposed by
  the reports.

  Args:
    args: the command line args to redact, e.g., sys.argv[1:].

  Returns:
    A copy of |args| where the value of each sensitive flag is replaced with a
    placeholder. The value can be given either as '--flag=value' or as
    '--flag value'.
  """
  redacted_args = []
  redact_next_arg = False
  for arg in args:
    flag, separator, _ = arg.partition('=')
    is_sensitive_flag = (
        flag.startswith('-') and flag.lstrip('-') in _SENSITIVE_FLAGS
    )
    if redact_next_arg:
      # |arg| is the value of the preceding sensitive flag.
      redacted_args.append(_REDACTED_FLAG_VALUE)
      # Keep redacting if |arg| is itself a sensitive flag without a value.
      # absl may have parsed the preceding arg as something else, e.g., the
      # value of another flag, in which case the next arg is the secret.
      redact_next_arg = is_sensitive_flag and not separator
      continue
    if is_sensitive_flag:
      if separator:
        arg = f'{flag}={_REDACTED_FLAG_VALUE}'
      else:
        redact_next_arg = True
    redacted_args.append(arg)
  return redacted_args
