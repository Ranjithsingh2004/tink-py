# Copyright 2024 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for tink.python.tink.integration.gcp_kms_aead."""

from absl.testing import absltest
from absl.testing import parameterized
from google.api_core import exceptions as core_exceptions
from google.cloud import kms_v1
import google_crc32c

from tink import core
from tink.integration.gcpkms import _gcp_kms_client


GCP_KEY_NAME = 'projects/p1/locations/global/keyRings/kr1/cryptoKeys/ck1'
PLAINTEXT = b'plaintext'
CIPHERTEXT = b'ciphertext'
ASSOCIATED_DATA = b'associated_data'
STRING_63 = 'A' * 63
STRING_64 = 'A' * 64
FAKE_PROJECT_ID = '~@#$%^&*()_+|}{POI}?><213:"L{O}µ÷åß∑' * 5


class CustomException(core_exceptions.GoogleAPIError):
  pass


def _encrypt_response(
    name: str = GCP_KEY_NAME + '/cryptoKeyVersions/1',
    ciphertext: bytes = CIPHERTEXT,
    ciphertext_crc32c: int | None = google_crc32c.value(CIPHERTEXT),
    verified_plaintext_crc32c: bool = True,
    verified_additional_authenticated_data_crc32c: bool = True,
) -> kms_v1.types.EncryptResponse:
  return kms_v1.types.EncryptResponse(
      name=name,
      ciphertext=ciphertext,
      ciphertext_crc32c=ciphertext_crc32c,
      verified_plaintext_crc32c=verified_plaintext_crc32c,
      verified_additional_authenticated_data_crc32c=(
          verified_additional_authenticated_data_crc32c
      ),
  )


class GcpKmsAeadTest(parameterized.TestCase):

  def setUp(self):
    super().setUp()
    absltest.mock.patch.object(kms_v1, 'KeyManagementServiceClient').start()

  def tearDown(self):
    absltest.mock.patch.stopall()
    super().tearDown()

  def test_client_null(self):
    with self.assertRaises(core.TinkError):
      _gcp_kms_client._GcpKmsAead(None, GCP_KEY_NAME)

  @parameterized.parameters(
      '',
      None,
      'wrong/kms/key/format',
      'projects/p1/locations/global/keyRings/kr1/cryptoKeys',
      'projects/p1/locations/global/keyRings/kr1/cryptoKeys/ck1/',
      'projects/p1/locations/global@/keyRings/kr1/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/kr1@/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/kr1/cryptoKeys/ck1@',
      'projects/p1/locations/' + STRING_64 + '/keyRings/kr1/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/' + STRING_64 + '/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/kr1/cryptoKeys/' + STRING_64,
      'gcprojects://projects/p1/locations/global/keyRings/kr1/cryptoKeys/ck1',
  )
  def test_key_name_format_wrong(self, key_name):
    with self.assertRaises(core.TinkError):
      _gcp_kms_client._GcpKmsAead(kms_v1.KeyManagementServiceClient(), key_name)

  def test_encryption_fails(self):
    kms_v1.KeyManagementServiceClient().encrypt.side_effect = CustomException()
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    with self.assertRaises(core.TinkError):
      gcp_aead.encrypt(CIPHERTEXT, ASSOCIATED_DATA)

  def test_decryption_fails(self):
    kms_v1.KeyManagementServiceClient().decrypt.side_effect = CustomException()
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    with self.assertRaises(core.TinkError):
      gcp_aead.decrypt(PLAINTEXT, ASSOCIATED_DATA)

  @parameterized.parameters(
      GCP_KEY_NAME,
      'projects/p1@comp!/locations/global/keyRings/kr1/cryptoKeys/ck1',
      'projects/' + FAKE_PROJECT_ID + '/locations/l1/keyRings/k1/cryptoKeys/c1',
      'projects/p1/locations/' + STRING_63 + '/keyRings/kr1/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/' + STRING_63 + '/cryptoKeys/ck1',
      'projects/p1/locations/global/keyRings/kr1/cryptoKeys/' + STRING_63,
  )
  def test_encryption_works(self, key_name):
    kms_v1.KeyManagementServiceClient().encrypt.return_value = (
        _encrypt_response(name=key_name + '/cryptoKeyVersions/1')
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), key_name
    )
    ciphertext = gcp_aead.encrypt(PLAINTEXT, ASSOCIATED_DATA)
    self.assertEqual(ciphertext, CIPHERTEXT)

  def test_encryption_with_key_version_works(self):
    key_name = GCP_KEY_NAME + '/cryptoKeyVersions/1'
    kms_v1.KeyManagementServiceClient().encrypt.return_value = (
        _encrypt_response(name=key_name)
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), key_name
    )
    self.assertEqual(gcp_aead.encrypt(PLAINTEXT, ASSOCIATED_DATA), CIPHERTEXT)

  @parameterized.parameters(
      (PLAINTEXT, ASSOCIATED_DATA), (PLAINTEXT, b''), (b'', b'')
  )
  def test_encryption_sends_checksums(self, plaintext, associated_data):
    kms_v1.KeyManagementServiceClient().encrypt.return_value = (
        _encrypt_response()
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    gcp_aead.encrypt(plaintext, associated_data)
    request = kms_v1.KeyManagementServiceClient().encrypt.call_args.kwargs[
        'request'
    ]
    self.assertEqual(
        kms_v1.types.EncryptRequest(request),
        kms_v1.types.EncryptRequest(
            name=GCP_KEY_NAME,
            plaintext=plaintext,
            plaintext_crc32c=google_crc32c.value(plaintext),
            additional_authenticated_data=associated_data,
            additional_authenticated_data_crc32c=google_crc32c.value(
                associated_data
            ),
        ),
    )

  @parameterized.named_parameters(
      ('wrong_ciphertext_checksum', {'ciphertext_crc32c': 1}),
      ('missing_ciphertext_checksum', {'ciphertext_crc32c': None}),
      ('modified_ciphertext', {'ciphertext': b'ciphertexT'}),
      ('plaintext_not_verified', {'verified_plaintext_crc32c': False}),
      (
          'associated_data_not_verified',
          {'verified_additional_authenticated_data_crc32c': False},
      ),
      ('missing_name', {'name': ''}),
      # The requested key name is a prefix of this name, but the key differs.
      (
          'other_key_name',
          {'name': GCP_KEY_NAME + '0/cryptoKeyVersions/1'},
      ),
  )
  def test_encryption_with_invalid_response_fails(self, response_fields):
    kms_v1.KeyManagementServiceClient().encrypt.return_value = (
        _encrypt_response(**response_fields)
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    with self.assertRaises(core.TinkError):
      gcp_aead.encrypt(PLAINTEXT, ASSOCIATED_DATA)

  def test_encryption_with_other_key_version_in_response_fails(self):
    kms_v1.KeyManagementServiceClient().encrypt.return_value = (
        _encrypt_response(name=GCP_KEY_NAME + '/cryptoKeyVersions/2')
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(),
        GCP_KEY_NAME + '/cryptoKeyVersions/1',
    )
    with self.assertRaises(core.TinkError):
      gcp_aead.encrypt(PLAINTEXT, ASSOCIATED_DATA)

  def test_decryption_works(self):
    kms_v1.KeyManagementServiceClient().decrypt.return_value = (
        kms_v1.types.DecryptResponse(
            plaintext=PLAINTEXT, plaintext_crc32c=google_crc32c.value(PLAINTEXT)
        )
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    plaintext = gcp_aead.decrypt(CIPHERTEXT, ASSOCIATED_DATA)
    self.assertEqual(plaintext, PLAINTEXT)

  @parameterized.parameters(0, None)
  def test_decryption_of_empty_plaintext_works(self, plaintext_crc32c):
    kms_v1.KeyManagementServiceClient().decrypt.return_value = (
        kms_v1.types.DecryptResponse(
            plaintext=b'', plaintext_crc32c=plaintext_crc32c
        )
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    self.assertEqual(gcp_aead.decrypt(CIPHERTEXT, ASSOCIATED_DATA), b'')

  @parameterized.parameters(ASSOCIATED_DATA, b'')
  def test_decryption_sends_checksums(self, associated_data):
    kms_v1.KeyManagementServiceClient().decrypt.return_value = (
        kms_v1.types.DecryptResponse(
            plaintext=PLAINTEXT, plaintext_crc32c=google_crc32c.value(PLAINTEXT)
        )
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    gcp_aead.decrypt(CIPHERTEXT, associated_data)
    request = kms_v1.KeyManagementServiceClient().decrypt.call_args.kwargs[
        'request'
    ]
    self.assertEqual(
        kms_v1.types.DecryptRequest(request),
        kms_v1.types.DecryptRequest(
            name=GCP_KEY_NAME,
            ciphertext=CIPHERTEXT,
            ciphertext_crc32c=google_crc32c.value(CIPHERTEXT),
            additional_authenticated_data=associated_data,
            additional_authenticated_data_crc32c=google_crc32c.value(
                associated_data
            ),
        ),
    )

  @parameterized.named_parameters(
      ('wrong_checksum', PLAINTEXT, 1),
      ('missing_checksum', PLAINTEXT, None),
      ('modified_plaintext', b'plaintexT', google_crc32c.value(PLAINTEXT)),
      ('missing_plaintext', b'', google_crc32c.value(PLAINTEXT)),
  )
  def test_decryption_with_invalid_response_fails(
      self, plaintext, plaintext_crc32c
  ):
    kms_v1.KeyManagementServiceClient().decrypt.return_value = (
        kms_v1.types.DecryptResponse(
            plaintext=plaintext, plaintext_crc32c=plaintext_crc32c
        )
    )
    gcp_aead = _gcp_kms_client._GcpKmsAead(
        kms_v1.KeyManagementServiceClient(), GCP_KEY_NAME
    )
    with self.assertRaises(core.TinkError):
      gcp_aead.decrypt(CIPHERTEXT, ASSOCIATED_DATA)


if __name__ == '__main__':
  absltest.main()
