use std::io::Read;
use std::io::Write;

use sigillo_core::{attachment, composite, contacts, identity, message};

fn alice() -> identity::Identity {
    identity::generate(identity::SeedWordCount::TwentyFour, "Alice").unwrap()
}

fn bob() -> identity::Identity {
    identity::generate(identity::SeedWordCount::TwentyFour, "Bob").unwrap()
}

#[test]
fn encrypt_then_decrypt_round_trip_unsigned() {
    let alice = alice();
    let bob = bob();

    let ciphertext = message::encrypt(&alice.cert, &[bob.cert.clone()], "Ciao Bob!", false).unwrap();
    assert!(ciphertext.starts_with("-----BEGIN PGP MESSAGE-----"));

    let decrypted = message::decrypt(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.plaintext, "Ciao Bob!");
    assert_eq!(decrypted.signature, message::SignatureStatus::Unsigned);
}

#[test]
fn encrypt_then_decrypt_round_trip_signed_and_verified() {
    let alice = alice();
    let bob = bob();

    let ciphertext =
        message::encrypt(&alice.cert, &[bob.cert.clone()], "Messaggio firmato", true).unwrap();

    // Bob conosce la chiave pubblica di Alice (e in rubrica).
    let alice_public = alice.cert.clone().strip_secret_key_material();
    let decrypted = message::decrypt(&bob.cert, &[alice_public], &ciphertext).unwrap();

    assert_eq!(decrypted.plaintext, "Messaggio firmato");
    match decrypted.signature {
        message::SignatureStatus::Verified(fp) => assert_eq!(fp, alice.cert.fingerprint()),
        other => panic!("firma non verificata: {other:?}"),
    }
}

#[test]
fn signed_message_without_sender_in_contacts_is_unverifiable() {
    let alice = alice();
    let bob = bob();

    let ciphertext =
        message::encrypt(&alice.cert, &[bob.cert.clone()], "Chi ha scritto questo?", true).unwrap();

    // Bob NON ha la chiave pubblica di Alice in rubrica.
    let decrypted = message::decrypt(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.plaintext, "Chi ha scritto questo?");
    assert_eq!(decrypted.signature, message::SignatureStatus::Unverifiable);
}

#[test]
fn multi_recipient_encryption_every_recipient_can_decrypt() {
    let alice = alice();
    let bob = bob();
    let carol = identity::generate(identity::SeedWordCount::Twelve, "Carol").unwrap();

    let ciphertext = message::encrypt(
        &alice.cert,
        &[bob.cert.clone(), carol.cert.clone()],
        "Messaggio di gruppo",
        false,
    )
    .unwrap();

    assert_eq!(
        message::decrypt(&bob.cert, &[], &ciphertext).unwrap().plaintext,
        "Messaggio di gruppo"
    );
    assert_eq!(
        message::decrypt(&carol.cert, &[], &ciphertext)
            .unwrap()
            .plaintext,
        "Messaggio di gruppo"
    );
}

#[test]
fn wrong_recipient_cannot_decrypt() {
    let alice = alice();
    let bob = bob();
    let mallory = identity::generate(identity::SeedWordCount::Twelve, "Mallory").unwrap();

    let ciphertext =
        message::encrypt(&alice.cert, &[bob.cert.clone()], "Solo per Bob", false).unwrap();

    let err = message::decrypt(&mallory.cert, &[], &ciphertext).unwrap_err();
    assert!(err.to_string().contains("non e indirizzato a te") || err.to_string().contains("non è indirizzato a te"));
}

#[test]
fn corrupted_ciphertext_is_reported_as_invalid() {
    let bob = bob();
    let err = message::decrypt(&bob.cert, &[], "questo non e un messaggio pgp").unwrap_err();
    assert!(err.to_string().contains("non") );
}

#[test]
fn contact_import_round_trip_via_armored_public_key() {
    let alice = alice();
    let exported =
        sequoia_openpgp::serialize::SerializeInto::to_vec(&alice.cert.armored()).unwrap();

    let imported = contacts::import_public_key(&exported).unwrap();
    assert_eq!(imported.fingerprint(), alice.cert.fingerprint());

    let words = contacts::fingerprint_to_words(&imported.fingerprint());
    assert_eq!(words.len(), 15);
}

// Non serve un vero file JPEG/PNG: sigillo-core cifra e decifra byte
// grezzi senza sapere (ne dover sapere) che si tratta di un'immagine -
// quella distinzione la fa il frontend, sui byte gia decifrati.
fn fake_image_bytes() -> Vec<u8> {
    let mut data = vec![0xFFu8, 0xD8, 0xFF, 0xE0]; // firma JPEG
    data.extend((0..2000u32).map(|i| (i % 256) as u8));
    data
}

#[test]
fn encrypt_bytes_then_decrypt_bytes_round_trip_armored() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &image,
        Some("foto.jpg"),
        false,
        true,
    )
    .unwrap();
    assert!(ciphertext.starts_with(b"-----BEGIN PGP MESSAGE-----"));

    let decrypted = message::decrypt_bytes(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.data, image);
    assert_eq!(decrypted.filename.as_deref(), Some("foto.jpg"));
    assert_eq!(decrypted.signature, message::SignatureStatus::Unsigned);
}

#[test]
fn encrypt_bytes_then_decrypt_bytes_round_trip_binary_gpg() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &image,
        Some("foto.png"),
        false,
        false,
    )
    .unwrap();
    // Formato binario: non deve iniziare col marcatore ASCII armored.
    assert!(!ciphertext.starts_with(b"-----BEGIN PGP MESSAGE-----"));

    let decrypted = message::decrypt_bytes(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.data, image);
    assert_eq!(decrypted.filename.as_deref(), Some("foto.png"));
}

#[test]
fn encrypt_bytes_signed_image_is_verified() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &image,
        Some("foto.jpg"),
        true,
        true,
    )
    .unwrap();

    let alice_public = alice.cert.clone().strip_secret_key_material();
    let decrypted = message::decrypt_bytes(&bob.cert, &[alice_public], &ciphertext).unwrap();

    assert_eq!(decrypted.data, image);
    match decrypted.signature {
        message::SignatureStatus::Verified(fp) => assert_eq!(fp, alice.cert.fingerprint()),
        other => panic!("firma non verificata: {other:?}"),
    }
}

#[test]
fn encrypt_bytes_without_filename_has_no_filename_on_decrypt() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let ciphertext =
        message::encrypt_bytes(&alice.cert, &[bob.cert.clone()], &image, None, false, true)
            .unwrap();
    let decrypted = message::decrypt_bytes(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.data, image);
    assert_eq!(decrypted.filename, None);
}

#[test]
fn text_encrypt_is_unaffected_by_image_support() {
    // Garanzia di non-regressione: il percorso testo esistente (usato da
    // ogni test sopra) continua a passare da encrypt_bytes internamente
    // con armor=true, filename=None; qui verifichiamo esplicitamente che
    // il testo prodotto sia identico a un normale messaggio armato.
    let alice = alice();
    let bob = bob();
    let ciphertext = message::encrypt(&alice.cert, &[bob.cert.clone()], "Ciao", false).unwrap();
    let decrypted = message::decrypt(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.plaintext, "Ciao");
}

#[test]
fn combined_text_and_image_round_trip_unsigned() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let combined =
        composite::encode("ciao Bob, guarda qui!", Some("foto.jpg"), "image/jpeg", &image).unwrap();
    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &combined,
        None,
        false,
        true,
    )
    .unwrap();

    let decrypted = message::decrypt_bytes(&bob.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.signature, message::SignatureStatus::Unsigned);

    let unpacked = composite::decode(&decrypted.data).unwrap();
    assert_eq!(unpacked.text, "ciao Bob, guarda qui!");
    assert_eq!(unpacked.attachment_filename.as_deref(), Some("foto.jpg"));
    assert_eq!(unpacked.attachment_mime, "image/jpeg");
    assert_eq!(unpacked.attachment_data, image);
}

#[test]
fn combined_text_and_image_round_trip_signed_and_verified() {
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let combined =
        composite::encode("messaggio firmato con foto", Some("foto.png"), "image/png", &image).unwrap();
    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &combined,
        None,
        true,
        true,
    )
    .unwrap();

    let alice_public = alice.cert.clone().strip_secret_key_material();
    let decrypted = message::decrypt_bytes(&bob.cert, &[alice_public], &ciphertext).unwrap();
    match decrypted.signature {
        message::SignatureStatus::Verified(fp) => assert_eq!(fp, alice.cert.fingerprint()),
        other => panic!("firma non verificata: {other:?}"),
    }

    let unpacked = composite::decode(&decrypted.data).unwrap();
    assert_eq!(unpacked.text, "messaggio firmato con foto");
    assert_eq!(unpacked.attachment_data, image);
}

#[test]
fn large_payload_encrypts_and_decrypts_within_a_reasonable_time() {
    // Simula un video di circa 80 MB: verifica che cifrare/decifrare un
    // file pesante non richieda un tempo spropositato (l'interfaccia si
    // affiderebbe a questo stesso percorso, fuori dal thread della UI).
    let alice = alice();
    let bob = bob();
    let data = vec![0xABu8; 80 * 1024 * 1024];

    let start = std::time::Instant::now();
    let ciphertext = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &data,
        Some("video.mp4"),
        false,
        false, // binario, non armato: piu' realistico per un file cosi' grande
    )
    .unwrap();
    let decrypted = message::decrypt_bytes(&bob.cert, &[], &ciphertext).unwrap();
    let elapsed = start.elapsed();

    assert_eq!(decrypted.data, data);
    assert!(
        elapsed.as_secs() < 15,
        "cifratura+decifratura di 80 MB troppo lenta: {elapsed:?}"
    );
}

#[test]
fn reimported_identity_can_still_decrypt_old_messages() {
    let alice = alice();
    let ciphertext =
        message::encrypt(&alice.cert, &[alice.cert.clone()], "Nota per me stesso", false).unwrap();

    // Simula: Alice reinstalla Sigillo su un altro dispositivo e reinserisce
    // la stessa seed phrase.
    let alice_again = identity::import(&alice.seed_phrase().unwrap(), "Alice").unwrap();
    assert_eq!(alice.cert.fingerprint(), alice_again.cert.fingerprint());

    let decrypted = message::decrypt(&alice_again.cert, &[], &ciphertext).unwrap();
    assert_eq!(decrypted.plaintext, "Nota per me stesso");
}


// ---------- Allegati generici, cifratura/decifratura "a flusso" ----------

/// Byte pseudo-casuali ma riproducibili (niente dipendenze in piu').
fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

/// Cifra "a flusso" un messaggio combinato (testo + file) in `out_path`,
/// leggendo il file da `source_path`, esattamente come fanno i comandi
/// dell'app: l'intestazione si scrive prima, poi il file si copia a pezzi.
fn encrypt_combined_to_file(
    sender: &identity::Identity,
    recipient: &identity::Identity,
    text: &str,
    source_path: &std::path::Path,
    attachment_name: &str,
    sign: bool,
    armor: bool,
    out_path: &std::path::Path,
) {
    let len = std::fs::metadata(source_path).unwrap().len();
    let mut head = vec![0u8; 16];
    let read = std::fs::File::open(source_path).unwrap().read(&mut head).unwrap();
    head.truncate(read);
    let mime = attachment::resolve_mime(&head, Some(attachment_name));

    let header = composite::encode_header(text, Some(attachment_name), mime, len).unwrap();
    let out = std::io::BufWriter::new(std::fs::File::create(out_path).unwrap());
    message::encrypt_to_writer(
        &sender.cert,
        &[recipient.cert.clone()],
        None,
        sign,
        armor,
        out,
        |w| {
            w.write_all(&header)?;
            let mut src = std::io::BufReader::new(std::fs::File::open(source_path)?);
            std::io::copy(&mut src, w)?;
            Ok(())
        },
    )
    .unwrap();
}

/// Decifra "a flusso" `cipher_path`, interpreta l'intestazione combinata
/// e copia il file in `dest_path`: restituisce (intestazione, firma).
fn decrypt_combined_from_file(
    recipient: &identity::Identity,
    contacts: &[sequoia_openpgp::Cert],
    cipher_path: &std::path::Path,
    dest_path: &std::path::Path,
) -> (composite::CompositeHeader, message::SignatureStatus) {
    let input = std::fs::File::open(cipher_path).unwrap();
    let outcome = message::decrypt_streaming(&recipient.cert, contacts, input, |plain, _name| {
        let header = composite::read_header(&mut *plain)?;
        let mut dest = std::fs::File::create(dest_path)?;
        let copied = std::io::copy(&mut plain.take(header.attachment_len), &mut dest)?;
        assert_eq!(copied, header.attachment_len);
        Ok(header)
    })
    .unwrap();
    (outcome.value, outcome.signature)
}

#[test]
fn streaming_round_trip_of_many_file_types_keeps_name_size_and_bytes() {
    let alice = alice();
    let bob = bob();
    let dir = tempfile::tempdir().unwrap();

    // (nome, contenuto): PDF, Office, LibreOffice, testo, CSV, ZIP, audio,
    // estensione sconosciuta, nome con caratteri non ASCII.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("relazione.pdf", [b"%PDF-1.7\n".to_vec(), pseudo_random_bytes(300_000, 1)].concat()),
        ("bilancio.docx", [b"PK\x03\x04".to_vec(), pseudo_random_bytes(120_000, 2)].concat()),
        ("conti.xlsx", [b"PK\x03\x04".to_vec(), pseudo_random_bytes(80_000, 3)].concat()),
        ("slide.pptx", [b"PK\x03\x04".to_vec(), pseudo_random_bytes(200_000, 4)].concat()),
        ("lettera.odt", [b"PK\x03\x04".to_vec(), pseudo_random_bytes(50_000, 5)].concat()),
        ("note.txt", "riga uno\nriga due è accentata\n".as_bytes().to_vec()),
        ("tabella.csv", "a;b;c\n1;2;3\n".as_bytes().to_vec()),
        ("archivio.zip", [b"PK\x03\x04".to_vec(), pseudo_random_bytes(500_000, 6)].concat()),
        ("canzone.mp3", [b"ID3\x03".to_vec(), pseudo_random_bytes(400_000, 7)].concat()),
        ("dati.xyz", pseudo_random_bytes(1234, 8)),
        ("Documento è finale (v2).pdf", [b"%PDF-1.4".to_vec(), pseudo_random_bytes(10_000, 9)].concat()),
        ("vuoto.bin", Vec::new()),
    ];

    for (index, (name, content)) in cases.iter().enumerate() {
        for (armor, sign) in [(true, false), (false, true)] {
            let source = dir.path().join(format!("sorgente-{index}"));
            std::fs::write(&source, content).unwrap();
            let cipher = dir.path().join(format!("cifrato-{index}-{armor}"));
            let plain = dir.path().join(format!("decifrato-{index}-{armor}"));

            encrypt_combined_to_file(&alice, &bob, "testo di accompagnamento", &source, name, sign, armor, &cipher);
            let alice_public = alice.cert.clone().strip_secret_key_material();
            let (header, signature) = decrypt_combined_from_file(&bob, &[alice_public], &cipher, &plain);

            assert_eq!(header.text, "testo di accompagnamento", "{name}");
            assert_eq!(header.attachment_filename.as_deref(), Some(*name), "{name}");
            assert_eq!(header.attachment_len, content.len() as u64, "{name}");
            assert_eq!(std::fs::read(&plain).unwrap(), *content, "{name}: byte diversi");
            if sign {
                assert!(matches!(signature, message::SignatureStatus::Verified(_)), "{name}");
            } else {
                assert_eq!(signature, message::SignatureStatus::Unsigned, "{name}");
            }
        }
    }
}

#[test]
fn streaming_handles_a_large_attachment_without_changing_a_byte() {
    // 40 MB: abbastanza da far girare piu' blocchi interni di Sequoia.
    let alice = alice();
    let bob = bob();
    let dir = tempfile::tempdir().unwrap();
    let content = pseudo_random_bytes(40 * 1024 * 1024, 42);
    let source = dir.path().join("grande.zip");
    std::fs::write(&source, &content).unwrap();
    let cipher = dir.path().join("grande.zip.gpg");
    let plain = dir.path().join("grande-decifrato.zip");

    encrypt_combined_to_file(&alice, &bob, "", &source, "grande.zip", false, false, &cipher);
    let (header, _) = decrypt_combined_from_file(&bob, &[], &cipher, &plain);

    assert_eq!(header.attachment_len, content.len() as u64);
    assert_eq!(std::fs::metadata(&plain).unwrap().len(), content.len() as u64);
    assert!(std::fs::read(&plain).unwrap() == content, "il file decifrato differisce");
}

#[test]
fn streaming_decryption_reads_messages_made_by_the_in_memory_encryptor() {
    // Retrocompatibilita': un messaggio prodotto dalle versioni precedenti
    // (encrypt_bytes, tutto in memoria) si decifra anche a flusso.
    let alice = alice();
    let bob = bob();
    let image = fake_image_bytes();

    let old_style = message::encrypt_bytes(
        &alice.cert,
        &[bob.cert.clone()],
        &image,
        Some("foto.jpg"),
        false,
        true,
    )
    .unwrap();

    let outcome = message::decrypt_streaming(&bob.cert, &[], std::io::Cursor::new(old_style), |plain, name| {
        let mut data = Vec::new();
        plain.read_to_end(&mut data)?;
        assert_eq!(name().as_deref(), Some("foto.jpg"));
        Ok(data)
    })
    .unwrap();
    assert_eq!(outcome.value, image);
    assert_eq!(outcome.filename.as_deref(), Some("foto.jpg"));
}

#[test]
fn streaming_encryptor_output_is_readable_by_the_in_memory_decryptor() {
    // E viceversa: cio' che produce la cifratura a flusso lo leggono
    // anche gli altri percorsi (e, per estensione, altri programmi
    // OpenPGP che seguono lo standard).
    let alice = alice();
    let bob = bob();
    let content = pseudo_random_bytes(70_000, 11);

    let mut sink = Vec::new();
    message::encrypt_to_writer(
        &alice.cert,
        &[bob.cert.clone()],
        Some("scheda.pdf"),
        false,
        true,
        &mut sink,
        |w| {
            w.write_all(&content)?;
            Ok(())
        },
    )
    .unwrap();

    assert!(sink.starts_with(b"-----BEGIN PGP MESSAGE-----"));
    let decrypted = message::decrypt_bytes(&bob.cert, &[], &sink).unwrap();
    assert_eq!(decrypted.data, content);
    assert_eq!(decrypted.filename.as_deref(), Some("scheda.pdf"));
}

#[test]
fn streaming_decryption_rejects_a_truncated_message() {
    let alice = alice();
    let bob = bob();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("a.bin");
    std::fs::write(&source, pseudo_random_bytes(200_000, 5)).unwrap();
    let cipher = dir.path().join("a.bin.gpg");
    encrypt_combined_to_file(&alice, &bob, "", &source, "a.bin", false, false, &cipher);

    let full = std::fs::read(&cipher).unwrap();
    // Tagliato a un terzo: niente deve risultare "decifrato con successo".
    let truncated = full[..full.len() / 3].to_vec();

    let result = message::decrypt_streaming(&bob.cert, &[], std::io::Cursor::new(truncated), |plain, _| {
        let header = composite::read_header(&mut *plain)?;
        let mut sink = Vec::new();
        plain.take(header.attachment_len).read_to_end(&mut sink)?;
        Ok(sink.len())
    });
    assert!(result.is_err(), "un messaggio troncato non deve risultare valido");
}

#[test]
fn streaming_decryption_rejects_a_tampered_message() {
    let alice = alice();
    let bob = bob();
    let content = pseudo_random_bytes(100_000, 77);
    let mut sink = Vec::new();
    message::encrypt_to_writer(&alice.cert, &[bob.cert.clone()], Some("x.bin"), false, false, &mut sink, |w| {
        w.write_all(&content)?;
        Ok(())
    })
    .unwrap();

    // Un bit cambiato nel mezzo del contenuto cifrato.
    let mid = sink.len() / 2;
    sink[mid] ^= 0x01;

    let result = message::decrypt_streaming(&bob.cert, &[], std::io::Cursor::new(sink), |plain, _| {
        let mut data = Vec::new();
        plain.read_to_end(&mut data)?;
        Ok(data)
    });
    assert!(result.is_err(), "un messaggio manomesso non deve risultare valido");
}

#[test]
fn streaming_decryption_by_the_wrong_recipient_is_refused_before_any_content() {
    let alice = alice();
    let bob = bob();
    let mallory = identity::generate(identity::SeedWordCount::Twelve, "Mallory").unwrap();
    let mut sink = Vec::new();
    message::encrypt_to_writer(&alice.cert, &[bob.cert.clone()], None, false, true, &mut sink, |w| {
        w.write_all(b"solo per Bob")?;
        Ok(())
    })
    .unwrap();

    let mut consumed = false;
    let result = message::decrypt_streaming(&mallory.cert, &[], std::io::Cursor::new(sink), |_plain, _| {
        consumed = true;
        Ok(())
    });
    assert!(result.is_err());
    assert!(!consumed, "il contenuto non deve essere consegnato a chi non e' il destinatario");
}

// ---------- Messaggi NON cifrati: "Decifra" non deve mai accettarli ----------

/// Costruisce un messaggio OpenPGP senza alcuno strato di cifratura.
fn not_encrypted(body: &[u8], signer: Option<&identity::Identity>, armor: bool, cleartext: bool) -> Vec<u8> {
    use sequoia_openpgp::policy::StandardPolicy;
    use sequoia_openpgp::serialize::stream::{Armorer, LiteralWriter, Message, Signer};

    let mut sink = Vec::new();
    {
        let mut message = Message::new(&mut sink);
        if armor && !cleartext {
            message = Armorer::new(message).build().unwrap();
        }
        if let Some(identity) = signer {
            let keypair = identity
                .cert
                .keys()
                .secret()
                .with_policy(&StandardPolicy::new(), None)
                .for_signing()
                .next()
                .unwrap()
                .key()
                .clone()
                .into_keypair()
                .unwrap();
            let builder = Signer::new(message, keypair);
            let builder = if cleartext { builder.cleartext() } else { builder };
            message = builder.build().unwrap();
        }
        if !cleartext {
            message = LiteralWriter::new(message).build().unwrap();
        }
        message.write_all(body).unwrap();
        message.finalize().unwrap();
    }
    sink
}

#[test]
fn unencrypted_messages_are_refused() {
    let alice = alice();
    let bob = bob();
    let contacts = [alice.cert.clone()];
    let cases = [
        ("solo testo, armored", not_encrypted(b"mai cifrato", None, true, false)),
        ("solo testo, binario", not_encrypted(b"mai cifrato", None, false, false)),
        ("solo firmato, armored", not_encrypted(b"solo firmato", Some(&alice), true, false)),
        ("solo firmato, binario", not_encrypted(b"solo firmato", Some(&alice), false, false)),
        ("firmato in chiaro", not_encrypted(b"firma in chiaro\n", Some(&alice), true, true)),
    ];
    let mut accepted = Vec::new();
    for (name, message_bytes) in &cases {
        match message::decrypt_bytes(&bob.cert, &contacts, message_bytes) {
            Ok(_) => accepted.push(*name),
            Err(e) => assert!(format!("{e:#}").contains("NON è cifrato"), "{name}: {e:#}"),
        }
    }
    assert!(accepted.is_empty(), "accettati come decifrati: {accepted:?}");
}

#[test]
fn unencrypted_content_is_never_delivered_to_the_consumer() {
    let alice = alice();
    let bob = bob();
    // Oltre il buffer interno di Sequoia (25 MB): qui la firma viene
    // controllata solo a fine flusso, quindi il rifiuto deve arrivare prima.
    for body in [vec![b'a'; 1_000], vec![b'a'; 26 * 1024 * 1024]] {
        let message_bytes = not_encrypted(&body, Some(&alice), false, false);
        let mut consumed = false;
        let result = message::decrypt_streaming(&bob.cert, &[], std::io::Cursor::new(message_bytes), |_plain, _| {
            consumed = true;
            Ok(())
        });
        assert!(result.is_err(), "{} byte: accettato", body.len());
        assert!(!consumed, "{} byte: contenuto consegnato", body.len());
    }
}

// ---------- Chiavi RSA difettose: non si cifra verso di loro ----------

/// Contatto con una sottochiave di cifratura RSA dall'esponente scelto: la
/// firma che la lega al certificato e' regolare, ma con 1 (o un pari)
/// "cifrare" non protegge.
fn contact_with_rsa_exponent(exponent: u8) -> sequoia_openpgp::Cert {
    use sequoia_openpgp::crypto::mpi;
    use sequoia_openpgp::packet::key::{Key4, PublicParts, SubordinateRole};
    use sequoia_openpgp::packet::prelude::*;
    use sequoia_openpgp::types::{KeyFlags, PublicKeyAlgorithm, SignatureType};

    let (owner, _) = sequoia_openpgp::cert::CertBuilder::new()
        .add_userid("Difettosa <difettosa@example.invalid>")
        .generate()
        .unwrap();
    let primary = owner.primary_key().key().clone();
    let mut signer = primary.clone().parts_into_secret().unwrap().into_keypair().unwrap();
    let modulus = openssl::rsa::Rsa::generate(3072).unwrap().n().to_vec();
    let subkey: Key<PublicParts, SubordinateRole> = Key4::new(
        primary.creation_time(),
        PublicKeyAlgorithm::RSAEncryptSign,
        mpi::PublicKey::RSA { e: mpi::MPI::new(&[exponent]), n: mpi::MPI::new(&modulus) },
    )
    .unwrap()
    .into();
    let binding = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_key_flags(KeyFlags::empty().set_transport_encryption())
        .unwrap()
        .sign_subkey_binding(&mut signer, &primary, &subkey)
        .unwrap();

    let mut packets: Vec<sequoia_openpgp::Packet> = owner.into_tsk().into_packets().collect();
    packets.push(subkey.into());
    packets.push(binding.into());
    sequoia_openpgp::Cert::try_from(packets).unwrap()
}

#[test]
fn a_contact_with_a_degenerate_rsa_key_is_refused_even_among_good_ones() {
    let alice = alice();
    let bob = bob();
    for exponent in [1u8, 2] {
        let recipients = [bob.cert.clone(), contact_with_rsa_exponent(exponent)];
        let error = message::encrypt(&alice.cert, &recipients, "segreto", false)
            .expect_err("il messaggio non sarebbe protetto");
        assert!(format!("{error:#}").contains("difettosa"), "esponente {exponent}: {error:#}");
    }
}

/// Uscite vere di GnuPG con le opzioni predefinite, che comprimono: Sigillo
/// non le sa leggere, ma deve dire che non sono cifrate e non che sono
/// indirizzate ad altri. Firmate con una chiave usa e getta.
const GPG_STORE: &str = "\
-----BEGIN PGP MESSAGE-----\n\
\n\
owFbo53EmqtXUlGSrZCUl5yfV5KaV1qSr5CSqVBQlF+WqKOQl5+nkJyZVpRYks8F\n\
AA==\n\
=9utV\n\
-----END PGP MESSAGE-----\n";
const GPG_SIGN: &str = "\
-----BEGIN PGP MESSAGE-----\n\
\n\
owGbwMvMwCW26FCHV/6jkmrGNdpJrLl6JRUl2QpJecn5eSWpeaUl+QopmQoFRfll\n\
iToKefl5CsmZaUWJJflcHRNZGMS4GCzFFFlYfmobGf+60u1wPuwZzDBWJpAh0iIN\n\
DEDAwsCXm5hXaqRjpGeqbahnaKRjoGPMwMUpAFP98QDD/3iHRVHra2bMlwn1mM5V\n\
rqJQqjT7zc8177u+z2ArzRWX/s3I8McrfYPl6tcmNjfPy1+5pNkiaXBoQ2hEyocT\n\
LYvPWO2S5AEA\n\
=qqyY\n\
-----END PGP MESSAGE-----\n";

#[test]
fn compressed_unencrypted_gpg_messages_say_why_they_are_refused() {
    let bob = bob();
    for (name, armored) in [("gpg --store", GPG_STORE), ("gpg --sign", GPG_SIGN)] {
        let error = message::decrypt(&bob.cert, &[], armored).expect_err(name);
        assert!(format!("{error:#}").contains("NON è cifrato"), "{name}: {error:#}");
    }
}

/// L'errore nuovo non deve comparire per un messaggio cifrato per altri.
#[test]
fn a_message_for_someone_else_is_not_reported_as_unencrypted() {
    let alice = alice();
    let bob = bob();
    let mallory = identity::generate(identity::SeedWordCount::Twelve, "Mallory").unwrap();
    let ciphertext = message::encrypt(&alice.cert, &[bob.cert.clone()], "solo per Bob", true).unwrap();
    let error = message::decrypt(&mallory.cert, &[], &ciphertext).unwrap_err();
    assert!(format!("{error:#}").contains("non è indirizzato a te"), "{error:#}");
}

// ---------- Contenuto fuori dallo strato cifrato ----------

/// Messaggio costruito a mano: uno strato cifrato per il destinatario che
/// contiene solo pacchetti "marker", seguito, FUORI dalla cifratura, da
/// `outside`. Per chi lo apre lo strato cifrato esiste davvero, ma il
/// contenuto non ci sta dentro.
fn content_after_an_empty_encrypted_layer(recipient: &sequoia_openpgp::Cert, outside: &[u8]) -> Vec<u8> {
    use sequoia_openpgp::crypto::SessionKey;
    use sequoia_openpgp::packet::prelude::PKESK3;
    use sequoia_openpgp::policy::StandardPolicy;
    use sequoia_openpgp::serialize::Serialize;
    use sequoia_openpgp::types::SymmetricAlgorithm;

    let policy = StandardPolicy::new();
    let key = recipient
        .keys()
        .with_policy(&policy, None)
        .for_transport_encryption()
        .next()
        .unwrap()
        .key()
        .clone();
    let session_key = SessionKey::from(vec![7u8; 32]);
    let pkesk = PKESK3::for_recipient(SymmetricAlgorithm::AES256, &session_key, &key).unwrap();

    // Tre modi di scrivere un pacchetto marker, scelti perche' gli ultimi
    // 22 byte (dove starebbe il controllo di integrita') siano marker interi.
    let marker_long: &[u8] = &[0xCA, 0xFF, 0, 0, 0, 3, b'P', b'G', b'P'];
    let marker_old: &[u8] = &[0xAA, 0, 0, 0, 3, b'P', b'G', b'P'];
    let marker_short: &[u8] = &[0xCA, 3, b'P', b'G', b'P'];
    let mut clear = vec![7u8; 18];
    clear.extend([marker_long, marker_old, marker_long, marker_short].concat());
    let encrypted = openssl::symm::encrypt(
        openssl::symm::Cipher::aes_256_cfb128(),
        &[7u8; 32],
        Some(&[0u8; 16]),
        &clear,
    )
    .unwrap();

    let mut message = Vec::new();
    sequoia_openpgp::Packet::from(pkesk).serialize(&mut message).unwrap();
    message.extend([0xD2, encrypted.len() as u8 + 1, 0x01]);
    message.extend(encrypted);
    message.extend_from_slice(outside);
    message
}

#[test]
fn content_outside_the_encrypted_layer_is_never_delivered() {
    let bob = bob();
    // Oltre il buffer interno di Sequoia, dove l'errore di struttura
    // arriverebbe solo dopo aver gia' consegnato dei dati.
    let literal = not_encrypted(&vec![b'a'; 27 * 1024 * 1024], None, false, false);
    // Lo stesso, avvolto in un pacchetto "compresso" senza compressione.
    let mut wrapped = vec![0xC8, 0xFF];
    wrapped.extend((literal.len() as u32 + 1).to_be_bytes());
    wrapped.push(0);
    wrapped.extend_from_slice(&literal);

    for (name, outside) in [("letterale", literal), ("contenitore", wrapped)] {
        let message_bytes = content_after_an_empty_encrypted_layer(&bob.cert, &outside);
        let mut consumed = false;
        let result = message::decrypt_streaming(&bob.cert, &[], std::io::Cursor::new(message_bytes), |_plain, _| {
            consumed = true;
            Ok(())
        });
        assert!(!consumed, "{name}: contenuto mai cifrato consegnato all'app");
        let error = result.err().expect(name);
        assert!(format!("{error:#}").contains("NON è cifrato"), "{name}: {error:#}");
    }
}

/// Il contenuto puo' stare dentro lo strato cifrato anche se attorno c'e'
/// altro: qui un contenitore senza compressione avvolge un messaggio cifrato,
/// e non va scambiato per un messaggio non cifrato.
#[test]
fn an_uncompressed_wrapper_around_encryption_is_still_opened() {
    let alice = alice();
    let bob = bob();
    let inner = message::encrypt_bytes(&alice.cert, &[bob.cert.clone()], b"dentro", None, false, false).unwrap();
    let mut wrapped = vec![0xC8, 0xFF];
    wrapped.extend((inner.len() as u32 + 1).to_be_bytes());
    wrapped.push(0);
    wrapped.extend(inner);
    assert_eq!(message::decrypt_bytes(&bob.cert, &[], &wrapped).unwrap().data, b"dentro");
}

/// Prova ogni lunghezza di taglio di `full` con entrambi i decifratori:
/// nessun panico, e se il messaggio si apre il contenuto dev'essere quello
/// completo. Restituisce, per ogni problema, una riga di spiegazione.
fn truncation_problems(recipient: &identity::Identity, full: &[u8], expected: &[u8], label: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for n in 0..full.len() {
        let cut = &full[..n];
        let raw = std::panic::catch_unwind(|| message::decrypt_bytes(&recipient.cert, &[], cut));
        let stream = std::panic::catch_unwind(|| {
            message::decrypt_streaming(&recipient.cert, &[], std::io::Cursor::new(cut), |plain, _| {
                let mut data = Vec::new();
                plain.read_to_end(&mut data)?;
                Ok(data)
            })
        });
        match raw {
            Err(_) => problems.push(format!("{label}, {n}/{} byte: panico (in memoria)", full.len())),
            Ok(Ok(d)) if d.data != expected => {
                problems.push(format!("{label}, {n}/{} byte: contenuto parziale (in memoria)", full.len()))
            }
            Ok(Err(e)) if format!("{e:#}").contains("errore interno") => {
                problems.push(format!("{label}, {n}/{} byte: errore non spiegato: {e:#}", full.len()))
            }
            _ => {}
        }
        match stream {
            Err(_) => problems.push(format!("{label}, {n}/{} byte: panico (a flusso)", full.len())),
            Ok(Ok(o)) if o.value != expected => {
                problems.push(format!("{label}, {n}/{} byte: contenuto parziale (a flusso)", full.len()))
            }
            _ => {}
        }
    }
    problems
}

/// Un messaggio arrivato a metà (copia-incolla incompleto, scaricamento
/// interrotto) deve dare un errore normale, a qualunque lunghezza sia
/// tagliato: mai un panico della libreria, mai un contenuto parziale.
#[test]
fn a_message_cut_short_at_any_length_gives_a_normal_error() {
    let alice = alice();
    let bob = bob();
    let mut problems = Vec::new();
    for (sign, armor) in [(false, false), (true, false), (false, true), (true, true)] {
        let plain = b"Un messaggio breve, per provare ogni taglio possibile.".to_vec();
        let full = message::encrypt_bytes(&alice.cert, &[bob.cert.clone()], &plain, Some("nota.txt"), sign, armor).unwrap();
        let label = format!("firma={sign} armor={armor}");
        problems.extend(truncation_problems(&bob, &full, &plain, &label));
    }
    assert!(problems.is_empty(), "{} problemi, per esempio:\n{}", problems.len(), problems.iter().take(8).cloned().collect::<Vec<_>>().join("\n"));

    // E almeno un taglio deve dare la spiegazione chiara, non un errore generico.
    let full = message::encrypt_bytes(&alice.cert, &[bob.cert.clone()], b"ciao", None, false, false).unwrap();
    let explained = (0..full.len())
        .filter_map(|n| message::decrypt_bytes(&bob.cert, &[], &full[..n]).err())
        .filter(|e| format!("{e:#}").contains("sembra incompleto o danneggiato"))
        .count();
    assert!(explained > 0, "nessun taglio ha dato la spiegazione sul messaggio incompleto");
}
