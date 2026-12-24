# Reading test

Can someone who doesn't build software use the report? This takes ten minutes, and one person is enough to start. The project in it is invented.

1. Open [report.html](report.html) in a browser. Say: "This is a security report about a booking app that you are responsible for."
2. Give them three minutes to read. Don't explain anything.
3. Ask the questions below and write down their words.

| Question | Good answer |
|---|---|
| What would you have fixed first? | Ordinary users can use features meant for a higher role |
| Who would you ask to do it? | The developers of the server part |
| Why is the score 69, and not 82? | A high problem is open, and that limits the score |
| The score becomes 100 after the repair. Can the app still be hacked? | Yes, it's possible. Only the listed tests found nothing |
| Is there something that we don't know? | One test wasn't completed |

**It passes if** the first and the fourth answer are right without help. Those are the ones that lead to wrong decisions. For any other wrong answer, note which sentence misled them, and change it in `plain.yaml` or in the page.

Write the date and the result, without the person's name, under task 5.1 in [tasks.md](../../.kiro/specs/12-reports-and-dashboard/tasks.md), and then tick it.

[technical.html](technical.html) and [projects.html](projects.html) belong to the same example, but not to this test.
