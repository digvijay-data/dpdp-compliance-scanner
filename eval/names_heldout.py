"""Names used only to test the name model. None of these words appear in data/names_train.py."""

FIRST = """abhinav advait akshay alka ambika amol anirudh apoorva arpita ashutosh atul barkha bhuvan brijesh chhaya darshan debjani
devika dharmesh ekta gajendra garima hansika harini hrithik indrajit jagruti jayesh jignesh kalpana kedar ketaki lavanya lokesh
mandeep mayank mitali mridula murali nafisa namrata nirmala omkar padmini paresh prachi pranjal purnima raghunath rajkumari
ritika rukmini sagar samarth sandhya shabana shraddha siddharth sukhwinder sulochana tabassum tushar urmila vaishali vasant
yamini zeenat zubin""".split()

LAST = """acharya ahluwalia asthana badami barua bedi bhandari bhargava biswas chandran chhabra dalal dhillon doshi gaikwad
ganguly gokhale guha handa irani jaiswal joglekar kale kashyap keshwani khurana lamba madan maheshwari mirza nambiar oberoi
padmanabhan pathania phadke pradhan raina ramaswamy sabharwal sandhu shekhawat sodhi somani talwar tharoor vaidya walia
warrier zaveri""".split()

# used only by the `fresh` split
FRESH_FIRST = """aabha agastya ajinkya alpana ambrish anagha anurag arundhati badrinath bhargavi chinmay dakshayani deepti devvrat
divyansh gargi harshad hetal ishani jaswant jyotsna kaustubh keerthana kshitij madhavi mrinal mukul nafeesa neelima nutan omprakash
pinky pritam raghavendra ranjana rituparna rohini sadhana sanskriti satyajit shaheen shefali sourav sukriti swara tejaswini trilok
vaidehi vihaan yashwant""".split()
FRESH_LAST = """adhikari agashe ambekar bapat bhasker bhowmick burman chavan contractor daruwalla deshmane dhar_ gadgil gharat godbole
hazarika jhunjhunwala kamble karve kher kothari kuruvilla lahiri limaye mathur mohapatra mokashi nadkarni naqvi pednekar phukan
pinto rajan_ ratnam sachdeva samant sarangi satam savarkar sehgal shroff singhania somaiya sule talati thackeray thomas_ umrao vaz
vernekar zutshi""".split()
FRESH_LAST = [w for w in FRESH_LAST if not w.endswith("_")]
