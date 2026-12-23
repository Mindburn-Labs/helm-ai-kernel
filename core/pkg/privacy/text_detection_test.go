package privacy

import (
	"reflect"
	"testing"
)

// The expected values are the output of the v0.14.0 binary for the same input.
func TestProtectRedactsNumbersLikeV0140(t *testing.T) {
	const phone, email = "[REDACTED_PHONE]", "[REDACTED_EMAIL]"
	for _, test := range []struct{ value, want any }{
		{"phone: 177991234567", "phone: " + phone},
		{"Phone number 177991234567", "Phone number " + phone},
		{"Tel. 74951234567101", "Tel. " + phone},
		{"WhatsApp 74951234567101", "WhatsApp " + phone},
		{"ids 12025550123456 and 2025550123", "ids " + phone + " and " + phone},
		{"1202555012345 2025550123", phone + " " + phone},
		{map[string]any{"phone": "177991234567"}, map[string]any{"phone": phone}},
		{map[string]any{"mobile": []any{"12025550123456"}}, map[string]any{"mobile": []any{phone}}},
		{map[string]any{"phone": float64(177991234567)}, map[string]any{"phone": phone}},

		{"national_id 7501015800087", "national_id " + phone},
		{"CNP 1750101123456", "CNP " + phone},
		{"NIR 175017512312345", "NIR " + phone},
		{"Thai ID 1101700230708", "Thai ID " + phone},
		{"Aadhaar 712345678901", "Aadhaar " + phone},
		{"IIN 750101300123", "IIN " + phone},
		{"IMSI 724051234567890", "IMSI " + phone},
		{map[string]any{"imsi": "724051234567890"}, map[string]any{"imsi": phone}},

		{"/tmp/run-1766500000123.log", "/tmp/run-" + phone + ".log"},
		{"1766500000123 recv 447911123456@s.whatsapp.net", phone + " recv " + email},
		{"1766500000123 from 79161234567@mail.ru ok", phone + " from " + email + " ok"},
		{"run 181093751174: mail 4155552671@txt.att.net", "run " + phone + ": mail " + email},

		{"https://api.telegram.org/x?chat_id=100123456789", "https://api.telegram.org/x?chat_id=100123456789"},
		{map[string]any{"run_id": float64(9876543210)}, map[string]any{"run_id": float64(9876543210)}},
	} {
		got, _, err := NewPrivacyManager().Protect(t.Context(), test.value)
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Errorf("Protect(%v) = %v, %v; want %v", test.value, got, err, test.want)
		}
	}
}
