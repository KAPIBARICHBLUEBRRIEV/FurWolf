package federation

import "errors"

// RU: Compare сверяет две подписанные версии одной позиции, полученные от разных зеркал.
// EN: Compare checks two signed observations of one position from independent mirrors.
func Compare(root, publisher string, a, b []byte) error {
	first, err := decode(root, publisher, a)
	if err != nil {
		return err
	}
	second, err := decode(root, publisher, b)
	if err != nil {
		return err
	}
	if first.Change.Cursor != second.Change.Cursor {
		return errors.New("different cursors cannot establish a fork")
	}
	if first.Proof.CaptureID != second.Proof.CaptureID {
		return ErrSequence
	}
	return nil
}

// RU: Difference перечисляет снимки, найденные только в одном из двух выбранных каталогов.
// EN: Difference lists captures matched by just one of two selected feeds.
func Difference(results Results, left, right string) (onlyLeft, onlyRight []string) {
	for _, hit := range results.Hits {
		var a, b bool
		for _, key := range hit.Publishers {
			a = a || key == left
			b = b || key == right
		}
		if a && !b {
			onlyLeft = append(onlyLeft, hit.ID)
		}
		if b && !a {
			onlyRight = append(onlyRight, hit.ID)
		}
	}
	return
}
